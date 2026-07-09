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
import sys
from pathlib import Path
from typing import Any

from voscus.engine.action_schema import Action, ActionValidationError
from voscus.engine.blast_radius import BlastRadiusError
from voscus.engine.errors import ENGINE_EVALUATION_ERRORS
from voscus.engine.orchestrator import EvaluationResult, evaluate_action
from voscus.engine.policy_engine import PolicyValidationError
from voscus.engine.provenance import UNVERIFIED_INPUT
from voscus.policy_provider import PolicyProvider

_DEFAULT_POLICY_PATH = "policies/default.yaml"
_log = logging.getLogger("voscus.cli.evaluate")

EXIT_OK = 0
EXIT_ENGINE_ERROR = 1
EXIT_USAGE_ERROR = 2

_INVALID_ACTION_MESSAGE = "error: invalid action JSON"


def _load_action_data(path: str) -> dict[str, Any] | None:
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


def _cmd_evaluate(args: argparse.Namespace) -> int:
    if args.verbose:
        logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)

    action_data = _load_action_data(args.action_json)
    if action_data is None:
        return EXIT_USAGE_ERROR

    try:
        action = Action.from_dict(action_data)
    except (ActionValidationError, BlastRadiusError):
        print(_INVALID_ACTION_MESSAGE, file=sys.stderr)
        return EXIT_USAGE_ERROR

    policy_path = args.policy or os.getenv("VOSCUS_POLICY_PATH", _DEFAULT_POLICY_PATH)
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


def build_parser() -> argparse.ArgumentParser:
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
        help="Policy YAML path (default: $VOSCUS_POLICY_PATH or policies/default.yaml)",
    )
    evaluate_parser.add_argument(
        "--json", action="store_true", help="Print the canonical result as JSON"
    )
    evaluate_parser.add_argument(
        "--verbose", "-v", action="store_true", help="Emit metadata-only logs to stderr"
    )
    evaluate_parser.set_defaults(func=_cmd_evaluate)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)
