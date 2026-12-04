"""Voscus Core command-line tools.

`voscus evaluate` performs local preview evaluation of a caller-supplied
Action. It does not authenticate connector observations and always evaluates
with observation=None and facts_source="unverified_input" — the same trust
boundary as POST /evaluate. Results are not persisted.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urljoin, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import UUID

from voscus.db.errors import (
    AuditValidationError,
    DatabaseConfigurationError,
)
from voscus.db.execution_service import ExecutionService
from voscus.db.service import DatabaseService
from voscus.db.store import DatabaseError, connect_db, is_schema_current
from voscus.engine.action_schema import ActionValidationError, build_action_from_agent_input
from voscus.engine.blast_radius import BlastRadiusError
from voscus.engine.errors import ENGINE_EVALUATION_ERRORS
from voscus.engine.orchestrator import EvaluationResult, evaluate_action
from voscus.engine.policy_engine import PolicyValidationError
from voscus.engine.provenance import UNVERIFIED_INPUT
from voscus.policy_provider import PolicyProvider

_DEFAULT_POLICY_PATH = "policies/default.yaml"
# Byte-identical copy of policies/default.yaml shipped inside the package so an
# installed `voscus evaluate` works outside a repository checkout. A test pins
# the two files together.
_BUNDLED_DEFAULT_POLICY_PATH = Path(__file__).parent / "bundled_policies" / "default.yaml"
_DEFAULT_DB_PATH = "data/voscus.db"
_log = logging.getLogger("voscus.cli.evaluate")

EXIT_OK = 0
EXIT_ENGINE_ERROR = 1
EXIT_USAGE_ERROR = 2
# Distinct from EXIT_ENGINE_ERROR so scripts can tell a missing execution
# (a normal absence) apart from an operational/database failure.
EXIT_NOT_FOUND = 3

_INVALID_ACTION_MESSAGE = "error: invalid action JSON"


def _load_action_data(path: str) -> dict[str, Any] | None:
    # pylint: disable=too-many-return-statements
    # Sequential input-validation ladder: one early return per failure mode.
    """Read and parse the file, extracting the Action dict (bare or wrapped).

    Returns None (after printing a sanitized error to stderr) on any input
    problem — the caller returns EXIT_USAGE_ERROR in that case.

    Form precedence: if the parsed root object has an "action" key, it is
    treated as the wrapper form and MUST contain only that key (any sibling
    — including facts_source, policy_version, etc. — is rejected, mirroring
    /evaluate's strict top-level allowlist). Otherwise the root object itself
    is treated as the bare Action dict. "action" is not a valid Action field
    name, so this detection is unambiguous.
    """
    try:
        raw_text = Path(path).read_text(encoding="utf-8")
    except OSError:
        print(f"error: cannot read action JSON file: {path}", file=sys.stderr)
        return None
    except UnicodeDecodeError:
        # A file that exists but isn't valid UTF-8 is invalid input, not a
        # read failure — classify it as EXIT_USAGE_ERROR like malformed JSON,
        # never let it fall through to an unhandled-exception path.
        print(_INVALID_ACTION_MESSAGE, file=sys.stderr)
        return None

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        print(_INVALID_ACTION_MESSAGE, file=sys.stderr)
        return None

    if not isinstance(data, dict):
        print(_INVALID_ACTION_MESSAGE, file=sys.stderr)
        return None

    if "action" in data:
        if set(data) != {"action"} or not isinstance(data["action"], dict):
            print(_INVALID_ACTION_MESSAGE, file=sys.stderr)
            return None
        return data["action"]

    return data


def _format_pretty(result: EvaluationResult) -> str:
    """Render a human-readable summary using the canonical result's actual
    field names — never invented labels."""
    dr = result.decision_result
    br = result.blast_radius
    rs = dr.risk_scores
    lines = [
        f"Decision: {dr.decision.value}",
        f"Facts Source: {result.facts_source}",
        f"Policy Version: {dr.policy_version}",
        "",
        "Risk Scores:",
        f"  overall_risk: {rs.overall_risk:.2f}",
        f"  security_risk: {rs.security_risk:.2f}",
        f"  operational_risk: {rs.operational_risk:.2f}",
        f"  compliance_risk: {rs.compliance_risk:.2f}",
        f"  financial_risk: {rs.financial_risk:.2f}",
        "",
        "Blast Radius:",
        f"  scope: {br.scope}",
        f"  systems: {', '.join(br.affected_systems) if br.affected_systems else 'none'}",
        f"  affected_users: {'unknown' if br.affected_users is None else br.affected_users}",
        f"  is_reversible: {br.is_reversible}",
        f"  recovery_difficulty: {br.recovery_difficulty}",
        f"  recovery_time_minutes: {br.recovery_time_minutes}",
        "",
        "Triggered Rules:",
    ]
    if dr.triggered_rules:
        lines.extend(f"  - {rule}" for rule in dr.triggered_rules)
    else:
        lines.append("  - none")
    lines += ["", "Explanation:", f"  {dr.explanation}"]
    return "\n".join(lines)


def _resolve_policy_path(explicit: str | None) -> str | Path:
    """Pick the policy file for `evaluate`.

    Precedence: --policy, then $VOSCUS_POLICY_PATH, then ./policies/default.yaml.
    Only when NONE of those was chosen explicitly and ./policies/default.yaml does
    not exist does this fall back to the bundled default policy. An explicit path
    that is missing, unreadable or invalid is never replaced by the bundled one —
    the load fails and the command errors, exactly as before (fail closed).
    """
    if explicit:
        return explicit
    env_path = os.getenv("VOSCUS_POLICY_PATH")
    if env_path is not None:
        # Set-but-empty is an explicit (broken) choice, not "unset": it fails to
        # load rather than silently selecting the bundled policy.
        return env_path
    if Path(_DEFAULT_POLICY_PATH).exists():
        return _DEFAULT_POLICY_PATH
    # Emitted only under --verbose (the only mode that enables INFO logging).
    _log.info("policy_source=bundled")
    return _BUNDLED_DEFAULT_POLICY_PATH


def _cmd_evaluate(args: argparse.Namespace) -> int:
    if args.verbose:
        logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)

    action_data = _load_action_data(args.action_json)
    if action_data is None:
        return EXIT_USAGE_ERROR

    try:
        action = build_action_from_agent_input(action_data)
    except (ActionValidationError, BlastRadiusError):
        print(_INVALID_ACTION_MESSAGE, file=sys.stderr)
        return EXIT_USAGE_ERROR

    policy_path = _resolve_policy_path(args.policy)
    try:
        policy_set = PolicyProvider.from_file(policy_path).get()
    except PolicyValidationError as exc:
        if args.verbose:
            _log.error("policy_load_failed exception_type=%s", type(exc).__name__)
        print("error: policy could not be loaded", file=sys.stderr)
        return EXIT_ENGINE_ERROR

    # Preview trust boundary, explicit: never derived from the input file.
    # This CLI does not create a ConnectorObservation and never claims
    # facts_source="connector_observed" — same boundary as POST /evaluate.
    try:
        result = evaluate_action(
            action=action,
            policy_set=policy_set,
            observation=None,
            facts_source=UNVERIFIED_INPUT,
        )
    except ENGINE_EVALUATION_ERRORS as exc:
        if args.verbose:
            _log.error(
                "engine_failure action_id=%s exception_type=%s",
                action.id, type(exc).__name__,
            )
        print("error: action could not be evaluated", file=sys.stderr)
        return EXIT_ENGINE_ERROR
    except Exception as exc:  # pylint: disable=broad-except
        # Unexpected — sanitized; no project debug-mode convention exists,
        # so a raw traceback is never shown.
        if args.verbose:
            _log.error(
                "unexpected_failure action_id=%s exception_type=%s",
                action.id, type(exc).__name__,
            )
        print("error: action could not be evaluated", file=sys.stderr)
        return EXIT_ENGINE_ERROR

    if args.verbose:
        # action.action_type is already a plain str (Action stores it
        # normalized, not as an enum) — matches how routes/evaluate.py logs
        # the same field.
        _log.info(
            "evaluation_completed action_id=%s action_type=%s decision=%s "
            "policy_version=%s facts_source=%s",
            action.id, action.action_type, result.decision_result.decision.value,
            result.decision_result.policy_version, result.facts_source,
        )

    if args.json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        print(_format_pretty(result))
    return EXIT_OK


# ---------------------------------------------------------------------------
# approvals
# ---------------------------------------------------------------------------


def _resolve_db_path(explicit: str | None) -> str:
    return explicit or os.getenv("VOSCUS_DB_PATH", _DEFAULT_DB_PATH)


def _open_db_service(db_path: str, *, read_only: bool = False) -> DatabaseService:
    """Open an existing, schema-current database for approvals/audit commands.

    Never creates a database: a missing path, unreadable file, or
    incompatible schema is a fail-closed configuration error, not an
    invitation to silently create an empty database at an operator-supplied
    location. Closes the connection on any post-connect failure.

    read_only=True opens the connection in genuine SQLite mode=ro (used by
    `voscus audit`, which never writes) — a real backstop, not just an
    application-level convention. Approval commands do not use this helper:
    they call the authenticated HTTP API and never open the database.
    """
    try:
        conn = connect_db(db_path, existing_only=True, read_only=read_only)
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise DatabaseConfigurationError("database could not be opened") from exc
    if not is_schema_current(conn):
        conn.close()
        raise DatabaseConfigurationError(
            "database schema is not compatible with this version of voscus"
        )
    return DatabaseService(conn)


class _ApprovalApiError(RuntimeError):
    """Safe CLI-facing failure from the authenticated approval API."""


class _RejectRedirects(HTTPRedirectHandler):
    """Never follow a redirect from the approval API.

    urllib's default handler re-sends every non-content header — including
    X-Voscus-Admin-Key — to the redirect target, whatever its host. Returning
    None makes urllib surface the 3xx as an HTTPError instead (fail closed).
    """

    def redirect_request(self, *_args, **_kwargs):  # noqa: D102
        return None


_NO_REDIRECT_OPENER = build_opener(_RejectRedirects)


def urlopen(request: Request, timeout: float):
    """Open an approval API request without following redirects.

    Module-level (named like urllib's) so tests can substitute the transport.
    """
    return _NO_REDIRECT_OPENER.open(request, timeout=timeout)


def _approval_path_segment(approval_id: str) -> str | None:
    """Return the approval ID percent-encoded as ONE path segment, or None.

    IDs are opaque server-minted strings (docs/api.md), so no format is assumed;
    only values that can never be an ID are refused. Encoding every reserved
    character (safe="") means an ID can never add path segments, a query or a
    fragment — e.g. "../admin/reload-policy#" cannot retarget the request.
    """
    if (not approval_id.strip() or approval_id in {".", ".."}
            or not approval_id.isprintable()):
        return None
    return quote(approval_id, safe="")


def _approval_api_config(args: argparse.Namespace) -> tuple[str, str]:
    base_url = (args.api_url or os.getenv("VOSCUS_API_URL") or "").strip()
    operator_key = (os.getenv("VOSCUS_OPERATOR_KEY") or "").strip()
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.username:
        raise _ApprovalApiError(
            "VOSCUS_API_URL or --api-url must be an HTTP(S) Voscus API URL"
        )
    if not operator_key:
        raise _ApprovalApiError("VOSCUS_OPERATOR_KEY is required")
    if not (operator_key.isascii() and operator_key.isprintable()):
        raise _ApprovalApiError("VOSCUS_OPERATOR_KEY must be printable ASCII")
    return base_url.rstrip("/") + "/", operator_key


def _approval_api_request(
    args: argparse.Namespace, method: str, path: str,
    body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    base_url, operator_key = _approval_api_config(args)
    payload = None if body is None else json.dumps(body).encode("utf-8")
    request_obj = Request(
        urljoin(base_url, path.lstrip("/")), data=payload, method=method,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-Voscus-Admin-Key": operator_key,
        },
    )
    try:
        with urlopen(request_obj, timeout=30) as response:  # noqa: S310
            parsed = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        if 300 <= exc.code < 400:
            raise _ApprovalApiError(
                # ASCII only: Windows consoles mangle non-ASCII on stderr.
                f"approval API redirected ({exc.code}); redirects are not followed; "
                "set VOSCUS_API_URL or --api-url to the final URL"
            ) from None
        try:
            error_body = json.loads(exc.read().decode("utf-8"))
            code = error_body.get("error", {}).get("code", "api_error")
        except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
            code = "api_error"
        raise _ApprovalApiError(f"approval API returned {exc.code} ({code})") from None
    except (URLError, TimeoutError, OSError):
        raise _ApprovalApiError("approval API is unavailable") from None
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise _ApprovalApiError("approval API returned an invalid response") from None
    except ValueError:
        # http.client rejects malformed URLs/headers with ValueError (InvalidURL);
        # ordered after the decode errors above, which subclass ValueError.
        raise _ApprovalApiError("invalid approval API request") from None
    if not isinstance(parsed, dict):
        raise _ApprovalApiError("approval API returned an invalid response")
    return parsed


def _cmd_approvals_list(args: argparse.Namespace) -> int:
    if not 1 <= args.limit <= 1000:
        print("error: --limit must be between 1 and 1000", file=sys.stderr)
        return EXIT_USAGE_ERROR
    try:
        body = _approval_api_request(
            args, "GET", f"/approvals?status=pending&limit={args.limit}"
        )
    except _ApprovalApiError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ENGINE_ERROR
    records = body.get("approvals")
    if not isinstance(records, list):
        print("error: approval API returned an invalid response", file=sys.stderr)
        return EXIT_ENGINE_ERROR

    if args.json:
        print(json.dumps(
            records, indent=2, sort_keys=True
        ))
    elif not records:
        print("No pending approvals.")
    else:
        print(f"{'ID':<36}  {'ROLE':<8}  {'URGENCY':<9}  {'CREATED_AT':<26}  ACTION_TYPE")
        for r in records:
            print(
                f"{r['approval_id']:<36}  {r.get('role', '-'):<8}  "
                f"{r.get('urgency', '-'):<9}  {r.get('requested_at', '-'):<26}  "
                f"{r.get('action_type', '-')}"
            )
    return EXIT_OK


def _resolve_approval_cli(args: argparse.Namespace, outcome: str) -> int:
    if not args.reason.strip():
        print("error: --reason must not be empty", file=sys.stderr)
        return EXIT_USAGE_ERROR
    segment = _approval_path_segment(args.approval_id)
    if segment is None:
        print("error: invalid approval id", file=sys.stderr)
        return EXIT_USAGE_ERROR
    try:
        record = _approval_api_request(
            args, "POST",
            f"/approvals/{segment}/"
            f"{'approve' if outcome == 'approved' else 'reject'}",
            {"reason": args.reason},
        )
    except _ApprovalApiError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ENGINE_ERROR

    if args.json:
        print(json.dumps(record, indent=2, sort_keys=True))
    else:
        approval_id = record.get("approval_id") or args.approval_id
        reviewer = record.get("reviewer")
        reviewer_note = f" by {reviewer}" if reviewer else ""
        print(f"Escalation {approval_id} {record.get('status', outcome)}{reviewer_note}.")
    return EXIT_OK


def _cmd_approvals_approve(args: argparse.Namespace) -> int:
    return _resolve_approval_cli(args, "approved")


def _cmd_approvals_reject(args: argparse.Namespace) -> int:
    return _resolve_approval_cli(args, "rejected")


# ---------------------------------------------------------------------------
# audit
# ---------------------------------------------------------------------------

_MAX_AUDIT_DAYS = 3650


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _sanitize_table_cell(value: str) -> str:
    """Render a value safely for single-line table output.

    Replaces any non-printable character (newlines, tabs, ANSI/terminal-
    escape bytes) with a \\xHH escape. Stored agent_id/action_type/rule-id
    values originate from caller-supplied Action/policy data with no
    printability constraint — a corrupted or adversarial value could
    otherwise inject terminal control sequences or break the table's line
    structure. JSON mode does not apply this — JSON's own string escaping
    already neutralizes control characters safely.
    """
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in value)


def _audit_entry_to_cli_dict(record: dict[str, Any]) -> dict[str, Any]:
    """Render a service-layer audit record with one stable JSON key set.

    list_audit_entries() already returns a normalized human_review dict
    (outcome/reviewed_by/reviewer_identity_source/reason, or None) — this
    is a near-passthrough, no CLI-level shape logic duplicated. Hash
    fields (previous_hash/entry_hash) are not part of list_audit_entries()'s
    query at all and are never included here.
    """
    return {
        "id": record["audit_id"],
        "event_type": record["event_type"],
        "timestamp": record["created_at"],
        "agent_id": record["agent_id"],
        "action_id": record["action_id"],
        "action_type": record["action_type"],
        "decision_id": record["decision_id"],
        "escalation_id": record["escalation_id"],
        "decision": record["decision"],
        "policy_version": record["policy_version"],
        "rules": record["rules"],
        "overall_risk": record["overall_risk"],
        "human_review": record["human_review"],
    }


def _cmd_audit_log(  # pylint: disable=too-many-locals,too-many-return-statements,too-many-branches
    args: argparse.Namespace,
) -> int:
    since: datetime | None = None
    if args.days is not None:
        if not 1 <= args.days <= _MAX_AUDIT_DAYS:
            print(
                f"error: --days must be between 1 and {_MAX_AUDIT_DAYS}", file=sys.stderr
            )
            return EXIT_USAGE_ERROR
        since = _utc_now() - timedelta(days=args.days)

    try:
        svc = _open_db_service(_resolve_db_path(args.db), read_only=True)
    except DatabaseConfigurationError:
        print("error: database is not available", file=sys.stderr)
        return EXIT_ENGINE_ERROR

    verified = False
    try:
        try:
            # verify_audit_chain() (if requested) and list_audit_entries()
            # share one explicit read transaction so both observe the
            # identical snapshot — see DatabaseService.read_snapshot().
            with svc.read_snapshot():
                if args.verify:
                    verification = svc.verify_audit_chain()
                    if not verification.valid:
                        print("error: audit chain verification failed", file=sys.stderr)
                        return EXIT_ENGINE_ERROR
                    verified = True
                records = svc.list_audit_entries(
                    agent_id=args.agent,
                    action_type=args.action_type,
                    decision=args.decision,
                    since=since,
                    limit=args.limit,
                )
        except AuditValidationError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_USAGE_ERROR
        except (DatabaseError, sqlite3.Error):
            print("error: unable to read audit records", file=sys.stderr)
            return EXIT_ENGINE_ERROR
        except Exception:  # pylint: disable=broad-except
            print("error: internal error", file=sys.stderr)
            return EXIT_ENGINE_ERROR
    finally:
        svc.close()

    if args.json:
        # Verification status goes to stderr in JSON mode — stdout must be
        # nothing but the JSON array, valid on its own regardless of
        # --verify or record count (including the empty-result "[]").
        if verified:
            print("Audit chain: valid", file=sys.stderr)
        print(json.dumps(
            [_audit_entry_to_cli_dict(r) for r in records], indent=2, sort_keys=True
        ))
    else:
        if verified:
            print("Audit chain: valid")
        if not records:
            print("No audit records found.")
        else:
            print(
                f"{'ID':<36}  {'EVENT':<22}  {'AGENT':<14}  {'ACTION_TYPE':<16}  "
                f"{'DECISION':<10}  {'RULES':<24}  {'RISK':<7}  {'REVIEW':<9}  TIMESTAMP"
            )
            for r in records:
                audit_id = _sanitize_table_cell(r["audit_id"])
                event = _sanitize_table_cell(r["event_type"])
                agent = _sanitize_table_cell(r["agent_id"] or "-")
                action_type = _sanitize_table_cell(r["action_type"] or "-")
                decision = _sanitize_table_cell(r["decision"] or "-")
                rules = _sanitize_table_cell(",".join(r["rules"]) if r["rules"] else "-")
                risk = "unknown" if r["overall_risk"] is None else f"{r['overall_risk']:.2f}"
                review = r["human_review"]["outcome"] if r["human_review"] else "-"
                timestamp = _sanitize_table_cell(r["created_at"])
                print(
                    f"{audit_id:<36}  {event:<22}  {agent:<14}  {action_type:<16}  "
                    f"{decision:<10}  {rules:<24}  {risk:<7}  {review:<9}  {timestamp}"
                )
    return EXIT_OK


# ---------------------------------------------------------------------------
# executions (read-only inspection)
# ---------------------------------------------------------------------------

# Internal/sensitive columns never surfaced by the CLI: request_id and
# request_fingerprint (tracing internals) and idempotency_key.
_EXECUTION_CLI_FIELDS = (
    "execution_id", "status", "action_id", "decision_id", "approval_id", "project_id",
    "session_id", "run_id", "executor_type", "executor_id", "attempt_number",
    "retry_of_execution_id", "created_at", "authorized_at", "started_at", "completed_at",
    "timed_out_at", "unknown_at", "cancelled_at", "last_reconciliation_attempt_at",
    "result_summary", "result_reference", "failure_code", "failure_summary",
    "cancellation_reason",
)


def _execution_to_cli_dict(execution: Any, *, show_metadata: bool) -> dict[str, Any]:
    """Stable, safe JSON key set for an execution record.

    metadata/observed_effects are omitted entirely unless show_metadata is set
    (never emitted as null/{} implying emptiness) because they may carry
    caller-supplied values.
    """
    d = execution.to_dict()
    record = {key: d[key] for key in _EXECUTION_CLI_FIELDS}
    if show_metadata:
        record["metadata"] = d["metadata"]
        record["observed_effects"] = d["observed_effects"]
    return record


def _print_execution_human(execution: Any, *, show_metadata: bool) -> None:
    d = execution.to_dict()

    def cell(value: Any) -> str:
        return "-" if value is None else _sanitize_table_cell(str(value))

    lines = [
        f"Execution:   {cell(d['execution_id'])}",
        f"Status:      {cell(d['status'])}",
        f"Action:      {cell(d['action_id'])}",
        f"Decision:    {cell(d['decision_id'])}",
        f"Approval:    {cell(d['approval_id'])}",
        f"Project:     {cell(d['project_id'])}",
        f"Executor:    {cell(d['executor_type'])} / {cell(d['executor_id'])}",
        f"Attempt:     {cell(d['attempt_number'])}",
        f"Retry of:    {cell(d['retry_of_execution_id'])}",
        f"Created:     {cell(d['created_at'])}",
        f"Authorized:  {cell(d['authorized_at'])}",
        f"Started:     {cell(d['started_at'])}",
        f"Completed:   {cell(d['completed_at'])}",
    ]
    for label, key in (
        ("Result:     ", "result_summary"), ("Result ref: ", "result_reference"),
        ("Failure:    ", "failure_code"), ("Failure msg:", "failure_summary"),
        ("Cancelled:  ", "cancellation_reason"),
    ):
        if d[key] is not None:
            lines.append(f"{label} {cell(d[key])}")
    if show_metadata:
        lines.append(
            f"Metadata:    {_sanitize_table_cell(json.dumps(d['metadata'], sort_keys=True))}"
        )
        lines.append(
            "Observed:    "
            + _sanitize_table_cell(json.dumps(d["observed_effects"], sort_keys=True))
        )
    print("\n".join(lines))


def _cmd_executions_get(args: argparse.Namespace) -> int:
    try:
        UUID(args.execution_id)
    except (ValueError, TypeError, AttributeError):
        print("error: invalid execution id", file=sys.stderr)
        return EXIT_USAGE_ERROR

    try:
        # Inspection performs no writes — open genuinely read-only (SQLite mode=ro).
        svc = _open_db_service(_resolve_db_path(args.db), read_only=True)
    except DatabaseConfigurationError:
        print("error: database is not available", file=sys.stderr)
        return EXIT_ENGINE_ERROR

    try:
        try:
            execution = ExecutionService(svc.connection).get_execution(args.execution_id)
        except (DatabaseError, sqlite3.Error):
            print("error: database operation failed", file=sys.stderr)
            return EXIT_ENGINE_ERROR
        except Exception:  # pylint: disable=broad-except
            print("error: internal error", file=sys.stderr)
            return EXIT_ENGINE_ERROR
    finally:
        svc.close()

    if execution is None:
        print("error: execution not found", file=sys.stderr)
        return EXIT_NOT_FOUND

    if args.json:
        print(json.dumps(
            _execution_to_cli_dict(execution, show_metadata=args.show_metadata),
            indent=2, sort_keys=True,
        ))
    else:
        _print_execution_human(execution, show_metadata=args.show_metadata)
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:  # pylint: disable=too-many-locals
    parser = argparse.ArgumentParser(prog="voscus", description="Voscus Core command-line tools")
    subparsers = parser.add_subparsers(dest="command", required=True)

    evaluate_parser = subparsers.add_parser(
        "evaluate", help="Locally preview-evaluate a canonical Action"
    )
    evaluate_parser.add_argument(
        "--action-json", required=True, metavar="PATH",
        help='Path to a JSON file: a bare Action object, or {"action": {...}}',
    )
    evaluate_parser.add_argument(
        "--policy", metavar="PATH", default=None,
        help=(
            "Policy YAML path (default: $VOSCUS_POLICY_PATH, else ./policies/default.yaml "
            "if present, else the bundled default policy)"
        ),
    )
    evaluate_parser.add_argument(
        "--json", action="store_true", help="Print the canonical result as JSON"
    )
    evaluate_parser.add_argument(
        "--verbose", "-v", action="store_true", help="Emit metadata-only logs to stderr"
    )
    evaluate_parser.set_defaults(func=_cmd_evaluate)

    approvals_parser = subparsers.add_parser(
        "approvals", help="Review and resolve pending human approvals"
    )
    approvals_subparsers = approvals_parser.add_subparsers(
        dest="approvals_command", required=True
    )

    list_parser = approvals_subparsers.add_parser("list", help="List pending approvals")
    list_parser.add_argument(
        "--api-url", metavar="URL", default=None,
        help="Voscus API URL (default: $VOSCUS_API_URL)",
    )
    list_parser.add_argument(
        "--limit", type=int, default=100, help="Maximum number of approvals to list (1-1000)",
    )
    list_parser.add_argument(
        "--json", action="store_true", help="Print results as JSON"
    )
    list_parser.set_defaults(func=_cmd_approvals_list)

    resolve_commands = (("approve", _cmd_approvals_approve), ("reject", _cmd_approvals_reject))
    for name, outcome_func in resolve_commands:
        resolve_parser = approvals_subparsers.add_parser(
            name, help=f"Mark a pending approval as {name}d"
        )
        resolve_parser.add_argument("approval_id", metavar="ID", help="Approval (escalation) ID")
        resolve_parser.add_argument(
            "--reason", required=True, help="Reason for this decision (required)",
        )
        resolve_parser.add_argument(
            "--api-url", metavar="URL", default=None,
            help="Voscus API URL (default: $VOSCUS_API_URL)",
        )
        resolve_parser.add_argument(
            "--json", action="store_true", help="Print the result as JSON"
        )
        resolve_parser.set_defaults(func=outcome_func)

    audit_parser = subparsers.add_parser(
        "audit", help="Inspect the read-only audit trail"
    )
    audit_subparsers = audit_parser.add_subparsers(dest="audit_command", required=True)

    log_parser = audit_subparsers.add_parser("log", help="List audit log entries")
    log_parser.add_argument(
        "--agent", default=None, metavar="AGENT_ID", help="Filter by actions.agent_id",
    )
    log_parser.add_argument(
        "--days", type=int, default=None, metavar="N",
        help=f"Only entries from the last N days (1-{_MAX_AUDIT_DAYS}), UTC cutoff",
    )
    log_parser.add_argument(
        "--action-type", dest="action_type", default=None, metavar="TYPE",
        help="Filter by canonical action type",
    )
    log_parser.add_argument(
        "--decision", default=None, metavar="DECISION",
        help="Filter by canonical decision (ALLOW/WARN/ESCALATE/BLOCK)",
    )
    log_parser.add_argument(
        "--limit", type=int, default=100, metavar="N", help="Maximum entries to list (1-1000)",
    )
    log_parser.add_argument(
        "--json", action="store_true", help="Print results as JSON"
    )
    log_parser.add_argument(
        "--verify", action="store_true", help="Run full audit-chain verification before listing",
    )
    log_parser.add_argument(
        "--db", metavar="PATH", default=None,
        help="Database path (default: $VOSCUS_DB_PATH or data/voscus.db)",
    )
    log_parser.set_defaults(func=_cmd_audit_log)

    executions_parser = subparsers.add_parser(
        "executions", help="Inspect execution records (read-only)"
    )
    executions_subparsers = executions_parser.add_subparsers(
        dest="executions_command", required=True
    )
    get_parser = executions_subparsers.add_parser("get", help="Show one execution by id")
    get_parser.add_argument("execution_id", metavar="ID", help="Execution ID (UUID)")
    get_parser.add_argument(
        "--db", metavar="PATH", default=None,
        help="Database path (default: $VOSCUS_DB_PATH or data/voscus.db)",
    )
    get_parser.add_argument("--json", action="store_true", help="Print the result as JSON")
    get_parser.add_argument(
        "--show-metadata", dest="show_metadata", action="store_true",
        help="Include execution metadata and observed_effects (may contain sensitive values)",
    )
    get_parser.set_defaults(func=_cmd_executions_get)

    _add_local_parsers(subparsers)

    return parser


def _cmd_hook(args: argparse.Namespace) -> int:
    # Imported lazily so the hook never loads the web server.
    from voscus import claude_code  # pylint: disable=import-outside-toplevel  # see above

    # Raw bytes as UTF-8: the console's default encoding would mangle file content.
    # utf-8-sig drops a leading byte-order mark, which Windows PowerShell adds to
    # piped text; without this every such call failed to parse and was blocked.
    stdin_text = sys.stdin.buffer.read().decode("utf-8-sig", errors="replace")
    result = claude_code.run_hook(args.event, stdin_text, dict(os.environ))
    if result.stdout:
        sys.stdout.write(result.stdout + "\n")
    if result.stderr:
        sys.stderr.write(result.stderr + "\n")
    return result.exit_code


def _cmd_init(args: argparse.Namespace) -> int:
    from voscus import claude_code  # pylint: disable=import-outside-toplevel  # lazy import

    project = None if args.user else Path(args.project).resolve()
    if project is not None and not project.is_dir():
        print(f"error: {project} is not a directory", file=sys.stderr)
        return EXIT_USAGE_ERROR
    try:
        report = (claude_code.uninstall(project, user=args.user) if args.remove
                  else claude_code.install(project, user=args.user))
    except claude_code.HookError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ENGINE_ERROR
    for line in report:
        print(line)
    if not args.remove:
        print("Start a new Claude Code session to load the hooks.")
    return EXIT_OK


def _add_local_parsers(subparsers) -> None:
    """Commands that run entirely on this machine: the demo and Claude Code setup."""
    demo_parser = subparsers.add_parser(
        "demo", help="Watch Voscus stop a rogue coding agent (runs locally, needs Git)",
    )
    demo_parser.add_argument(
        "--auto", action="store_true",
        help="Make the human decisions automatically (for recordings and CI)",
    )
    demo_parser.set_defaults(func=_cmd_demo)

    hook_parser = subparsers.add_parser(
        "hook", help="Claude Code hook entry point (configured by `voscus init`)",
    )
    hook_parser.add_argument("event", choices=("pre-tool-use", "post-tool-use"))
    hook_parser.set_defaults(func=_cmd_hook)

    init_parser = subparsers.add_parser(
        "init", help="Add Voscus to Claude Code (this project, or --user for all)",
    )
    scope = init_parser.add_mutually_exclusive_group()
    scope.add_argument(
        "--project", metavar="DIR", default=".", help="Project directory (default: current)",
    )
    scope.add_argument(
        "--user", action="store_true",
        help="Install for every project you open in Claude Code (~/.claude/settings.json)",
    )
    init_parser.add_argument(
        "--remove", action="store_true", help="Remove the Voscus hooks again",
    )
    init_parser.set_defaults(func=_cmd_init)


def _cmd_demo(args: argparse.Namespace) -> int:
    # Imported lazily: the demo pulls in the server, runtime and guarded Git,
    # which the other commands do not need.
    from voscus import demo  # pylint: disable=import-outside-toplevel  # see above

    try:
        return demo.run_demo(auto=args.auto or not sys.stdin.isatty(), operator_cli=main)
    except demo.DemoError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ENGINE_ERROR


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)
