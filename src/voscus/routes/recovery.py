"""Dual-authenticated operator API for uncertain and stuck operations.

Recovery requires both a named operator credential and the owning agent's
credential. The first establishes human/operator provenance; the second scopes
every lookup to one principal. ``X-Voscus-Project-ID`` further scopes the
request, with an absent header selecting only the default project bucket.

No endpoint redispatches work. Reconcile either records an UNKNOWN probe or
applies the same conservative expired-lease disposition as the background
reconciler. Resolve accepts only a compact evidence descriptor, never raw
provider output or mutation content.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
from datetime import datetime, timezone
from typing import Any

from flask import Blueprint, current_app, jsonify, request

from voscus.db.operation_ledger import (
    LedgerRow,
    LedgerStatus,
    ReservedScopeError,
    find_recovery_candidate,
    list_recovery_candidates,
    normalize_project_scope,
    recovery_reference,
    transition,
)
from voscus.db.project_service import ProjectNotFoundError, ProjectService
from voscus.db.store import append_audit_event
from voscus.db.txn import owned_transaction
from voscus.domain_model.enums import ExecutionStatus
from voscus.github_gateway import idempotency as github_ledger
from voscus.github_gateway.recovery import ATTRIBUTION_CLASSES
from voscus.routes.support import (
    authorize_admin,
    check_agent_api_key,
    inject_request_id,
    load_json_object_request,
    read_project_key,
    request_id_error,
    resolve_header_request_id,
)

recovery_blueprint = Blueprint("recovery", __name__)

_log = logging.getLogger(__name__)
_HEX_64 = re.compile(r"^[0-9a-f]{64}$")
_ACTIVE = {
    LedgerStatus.CLAIMED, LedgerStatus.EVALUATED,
    LedgerStatus.AWAITING_APPROVAL, LedgerStatus.APPROVED,
    LedgerStatus.APPROVED_AWAITING_RESUME,
    LedgerStatus.EXECUTION_CLAIMED, LedgerStatus.EXECUTING,
}


def _authorize(request_id: str):
    operator = authorize_admin()
    if operator.error is not None:
        return None, None, inject_request_id(operator.error, request_id)
    assert operator.principal is not None
    if operator.principal.id.startswith("shared:"):
        return None, None, request_id_error(
            403, "individual_operator_required",
            "A named operator credential is required for recovery", request_id,
        )
    owner = check_agent_api_key()
    if owner.error is not None:
        return None, None, inject_request_id(owner.error, request_id)
    assert owner.principal is not None
    return operator.principal, owner.principal, None


def _services(request_id: str):
    execution_service = current_app.config.get("VOSCUS_EXECUTION_SERVICE")
    if execution_service is None:
        return None, request_id_error(
            503, "db_not_configured", "Recovery service is not available", request_id,
        )
    return execution_service, None


def _project_scope(request_id: str):
    supplied, header_error = read_project_key(request_id)
    if header_error is not None:
        return None, header_error
    try:
        return normalize_project_scope(supplied), None
    except ReservedScopeError:
        return None, request_id_error(
            400, "invalid_project_scope", "Project scope is invalid", request_id,
        )


def _kind(row: LedgerRow) -> str:
    return "unknown" if row.status == LedgerStatus.UNKNOWN else "stuck"


def _serialize(row: LedgerRow) -> dict[str, Any]:
    return {
        "operation_ref": recovery_reference(row),
        "kind": _kind(row),
        "principal_id": row.principal_id,
        "project_id": row.project_id,
        "operation": row.operation,
        "status": row.status,
        "policy_outcome": row.policy_outcome,
        "action_id": row.action_id,
        "decision_id": row.decision_id,
        "approval_id": row.approval_id,
        "execution_id": row.execution_id,
        "lease_expires_at": row.lease_expires_at,
        "abandon_deadline": row.abandon_deadline,
        "attempt_count": row.attempt_count,
        "fencing_token": row.fencing_token,
        "external_correlation_id": row.external_correlation_id,
        "external_state_evidence": row.external_state_evidence,
        "reconciled_at": row.reconciled_at,
    }


def _serialize_github(row: github_ledger.LedgerRow) -> dict[str, Any]:
    return {
        "operation_ref": github_ledger.recovery_reference(row),
        "kind": "unknown" if row.status == "unknown" else "stuck",
        "principal_id": row.principal_id,
        "project_id": row.project_id,
        "operation": f"github.{row.operation}",
        "status": row.status,
        "repository": row.repository,
        "action_id": row.action_id,
        "decision_id": row.decision_id,
        "approval_id": row.approval_id,
        "execution_id": row.execution_id,
        "lease_expires_at": row.lease_expires_at,
        "fencing_token": row.fencing_token,
        "external_correlation_id": row.external_correlation_id,
        "external_state_evidence": row.external_state_evidence,
    }


def _bridged_project(conn, principal_id: str, project_scope: str) -> str | None:
    """Resolve through the same canonical repository as lifecycle requests."""
    try:
        return ProjectService(conn).resolve_key_for_agent(
            project_key=project_scope, agent_id=principal_id,
        )
    except ProjectNotFoundError:
        return None


def _project_link_is_compatible(conn, principal_id, project_scope, execution) -> bool:
    """Compare scope only to scope and lifecycle UUID only to UUID.

    The ledger's ``project_id`` is an authenticated project SCOPE string;
    ``executions.project_id`` is a canonical lifecycle project UUID. Comparing
    them directly — as this did — is never true outside the unscoped case, so
    scoped unified work was listable but could never be inspected or resolved.

    Two branches, and a row must satisfy exactly one:

      A. the execution is linked to a project, and it is the project this
         (agent, scope) maps to;
      B. the execution has no project, session or run at all.

    A row whose execution has no project but does have a session or run fails
    both, as does one whose execution lives in a different project than the
    caller's scope. This mirrors ``GitHubAutomaticRecovery.due_candidates``;
    the two must be changed together.
    """
    _, execution_project, session_id, run_id = execution
    if execution_project is not None:
        bridged = _bridged_project(conn, principal_id, project_scope)
        return bridged is not None and execution_project == bridged
    return session_id is None and run_id is None


def _lifecycle_rows_agree(conn, principal_id, project_scope, execution) -> bool:
    """A referenced session and run must exist and agree with the caller.

    Foreign keys prove the rows exist, not that their project, owner or scope
    match this request. ``owner_agent_id``/``project_scope`` are compared with
    ``!=`` so a pre-026 or non-API lifecycle row, whose columns are NULL, fails
    closed rather than matching.
    """
    _, execution_project, session_id, run_id = execution
    if session_id is not None:
        session = conn.execute(
            "SELECT project_id, owner_agent_id, project_scope "
            "FROM sessions WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        if session is None or (
            session[0] != execution_project
            or session[1] != principal_id
            or session[2] != project_scope
        ):
            return False
    if run_id is not None:
        run = conn.execute(
            "SELECT project_id, session_id, owner_agent_id, project_scope "
            "FROM runs WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        if run is None or (
            run[0] != execution_project
            or run[1] != session_id
            or run[2] != principal_id
            or run[3] != project_scope
        ):
            return False
    return True


def _execution_link_is_valid(conn, principal_id, project_scope, row, action) -> bool:
    """Every link between the ledger row, its action and its execution agrees."""
    execution = conn.execute(
        "SELECT action_id, project_id, session_id, run_id "
        "FROM executions WHERE execution_id = ?",
        (row.execution_id,),
    ).fetchone()
    if execution is None or execution[0] != row.action_id:
        return False
    # The action carries its own project, session and run, written independently
    # of the execution's; nothing in the schema forces them to agree.
    if action is None or tuple(action[1:4]) != tuple(execution[1:4]):
        return False
    return (
        _project_link_is_compatible(conn, principal_id, project_scope, execution)
        and _lifecycle_rows_agree(conn, principal_id, project_scope, execution)
    )


def _candidate_is_visible(conn, principal_id: str, project_id: str, row) -> bool:
    """Whether this ledger row may be shown to ``principal_id``.

    Split out of :func:`_candidate` so the LIST path can ask it about a row it
    already holds. Previously the list re-resolved every result through
    :func:`find_recovery_candidate`, which re-runs
    ``list_recovery_candidates(limit=1000)`` and scans it linearly -- so a
    100-row page performed ~100 full ledger scans to rediscover rows it had
    already fetched. The predicate itself is unchanged.
    """
    action = None
    if row.action_id is not None:
        action = conn.execute(
            "SELECT agent_id, project_id, session_id, run_id "
            "FROM actions WHERE action_id = ?",
            (row.action_id,),
        ).fetchone()
        if action is None or action[0] != principal_id:
            return False
    if row.execution_id is not None and not _execution_link_is_valid(
        conn, principal_id, project_id, row, action
    ):
        return False
    return True


def _candidate(conn, principal_id: str, project_id: str, reference: str):
    """Resolve an opaque reference to a row this caller may see, or None.

    The detail path's entry point: it must resolve the reference, so it pays for
    the lookup. The list path uses :func:`_candidate_is_visible` instead.
    """
    row = find_recovery_candidate(
        conn, principal_id=principal_id, project_id=project_id,
        reference=reference,
    )
    if row is None:
        return None
    return row if _candidate_is_visible(conn, principal_id, project_id, row) else None


def _github_candidate_is_visible(conn, principal_id: str, row) -> bool:
    """The GitHub-ledger counterpart of :func:`_candidate_is_visible`."""
    action = None
    if row.action_id is not None:
        action = conn.execute(
            "SELECT agent_id, project_id FROM actions WHERE action_id = ?",
            (row.action_id,),
        ).fetchone()
        if action is None or action[0] != principal_id:
            return False
    if row.execution_id is not None:
        execution = conn.execute(
            "SELECT action_id, project_id FROM executions WHERE execution_id = ?",
            (row.execution_id,),
        ).fetchone()
        if execution is None or execution[0] != row.action_id:
            return False
        if action is None or (
            (execution[1] or "__default__")
            != (action[1] or "__default__")
        ):
            return False
    return True


def _github_candidate(conn, principal_id: str, project_id: str, reference: str):
    row = github_ledger.find_recovery_candidate(
        conn, principal_id=principal_id, project_id=project_id,
        reference=reference,
    )
    if row is None:
        return None
    return row if _github_candidate_is_visible(conn, principal_id, row) else None


def _find_candidate(conn, principal_id: str, project_id: str, reference: str):
    if reference.startswith("gh_"):
        return "github", _github_candidate(
            conn, principal_id, project_id, reference
        )
    return "operation", _candidate(conn, principal_id, project_id, reference)


def _ledger_audit(  # pylint: disable=too-many-arguments
    conn, event_type: str, row: LedgerRow, *, operator_id: str,
    request_id: str, evidence: dict[str, Any] | None = None,
) -> None:
    metadata: dict[str, Any] = {
        "audit_schema_version": "1.0",
        "operation": row.operation,
        "operation_key_sha256": hashlib.sha256(
            row.idempotency_key.encode("utf-8")
        ).hexdigest(),
        "principal_id": row.principal_id,
        "project_scope": row.project_id,
        "status": row.status,
        "fencing_token": row.fencing_token,
        "attempt_count": row.attempt_count,
        "request_id": request_id,
        "operator_id": operator_id,
    }
    if evidence is not None:
        metadata["reconciliation_evidence"] = evidence
    append_audit_event(
        conn, event_type=event_type, actor_type="admin", actor_id=operator_id,
        action_id=row.action_id, decision_id=row.decision_id,
        escalation_id=row.approval_id, execution_id=row.execution_id,
        metadata=metadata,
    )


def _github_audit(  # pylint: disable=too-many-arguments
    conn, event_type: str, row: github_ledger.LedgerRow, *, operator_id: str,
    request_id: str, evidence: dict[str, Any] | None = None,
) -> None:
    metadata: dict[str, Any] = {
        "audit_schema_version": "1.0", "operation": f"github.{row.operation}",
        "operation_key_sha256": hashlib.sha256(
            row.idempotency_key.encode("utf-8")
        ).hexdigest(),
        "principal_id": row.principal_id, "project_scope": row.project_id,
        "status": row.status, "fencing_token": row.fencing_token,
        "request_id": request_id, "operator_id": operator_id,
        "recovery_source": "github_gateway",
    }
    if evidence is not None:
        metadata["reconciliation_evidence"] = evidence
    append_audit_event(
        conn, event_type=event_type, actor_type="admin", actor_id=operator_id,
        action_id=row.action_id, decision_id=row.decision_id,
        escalation_id=row.approval_id, execution_id=row.execution_id,
        metadata=metadata,
    )


def _list_audit(  # pylint: disable=too-many-arguments
    conn, *, operator_id: str, principal_id: str, project_id: str,
    status: str, result_count: int, request_id: str,
) -> None:
    append_audit_event(
        conn, event_type="recovery_operations_listed", actor_type="admin",
        actor_id=operator_id,
        metadata={
            "audit_schema_version": "1.0", "operator_id": operator_id,
            "principal_id": principal_id, "project_scope": project_id,
            "status_filter": status, "result_count": result_count,
            "request_id": request_id,
        },
    )


def _parse_evidence(data: Any) -> dict[str, str] | None:
    """The five-key safe descriptor, validated identically on every path.

    This shape is encoded in three places — ``GitHubStateEvidence.descriptor``,
    ``GitHubAutomaticRecovery._safe_descriptor`` and here — and they must change
    together. ``attribution`` says how strongly the observation ties the state to
    the operation; the verifier compares it again on reattestation, so a
    relabelled descriptor cannot resolve anything.
    """
    if not isinstance(data, dict) or set(data) != {
        "source", "reference", "observed_at", "digest", "attribution",
    }:
        return None
    limits = {"source": 80, "reference": 500, "observed_at": 80, "digest": 64,
              "attribution": 32}
    result: dict[str, str] = {}
    for key, limit in limits.items():
        value = data.get(key)
        if not isinstance(value, str) or not value.strip() or len(value) > limit:
            return None
        result[key] = value.strip()
    if _HEX_64.fullmatch(result["digest"]) is None:
        return None
    if result["attribution"] not in ATTRIBUTION_CLASSES:
        return None
    return result


def _verify_evidence(
    *, source: str, row: Any, outcome: str, evidence: dict[str, str],
    request_id: str,
):
    """Require server-owned attestation; operator authentication is not evidence."""
    verifier = current_app.config.get("VOSCUS_RECOVERY_EVIDENCE_VERIFIER")
    if not callable(verifier):
        return None, request_id_error(
            503, "recovery_evidence_verifier_unavailable",
            "Trusted recovery evidence verification is unavailable", request_id,
        )
    context = _evidence_context(source, row, outcome=outcome)
    try:
        verifier_id = verifier(evidence=dict(evidence), context=context)
    except Exception:  # pylint: disable=broad-except
        _log.error(
            "voscus.recovery.evidence_verifier_failed",
            extra={"request_id": request_id},
        )
        return None, request_id_error(
            503, "recovery_evidence_verification_failed",
            "Trusted recovery evidence verification failed", request_id,
        )
    if (
        not isinstance(verifier_id, str) or not verifier_id.strip()
        or len(verifier_id) > 100
    ):
        return None, request_id_error(
            422, "recovery_evidence_unverified",
            "Recovery evidence could not be verified", request_id,
        )
    return verifier_id.strip(), None


def _evidence_context(source: str, row: Any, *, outcome: str | None) -> dict[str, Any]:
    serialized = _serialize_github(row) if source == "github" else _serialize(row)
    return {
        "operation_ref": serialized["operation_ref"],
        "ledger_source": source,
        "principal_id": row.principal_id,
        "project_id": row.project_id,
        "operation": serialized["operation"],
        "repository": serialized.get("repository"),
        "proposed_outcome": outcome,
        "external_correlation_id": row.external_correlation_id,
        "desired_state": row.external_state_evidence,
    }


def _parse_ledger_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _reconcile_github(service, row, *, operator_id: str, request_id: str):
    """Conservatively probe or quarantine one GitHub gateway row."""
    if row.status == "unknown":
        if row.execution_id is None:
            return request_id_error(
                409, "execution_link_missing",
                "Unknown operation has no execution link", request_id,
            )
        service.reconcile_execution(
            row.execution_id, observed_outcome=ExecutionStatus.UNKNOWN,
            evidence=row.external_state_evidence or {"source": "github_gateway"},
            actor=operator_id, request_id=request_id,
        )
        refreshed = github_ledger.load(service.connection, row.identity)
        assert refreshed is not None
        return jsonify({**_serialize_github(refreshed), "request_id": request_id}), 200

    now = datetime.now(timezone.utc)
    if row.status not in github_ledger.ACTIVE_STATUSES or row.lease_is_live(now):
        return request_id_error(
            409, "operation_not_reconcilable",
            "Operation is not currently reconcilable", request_id,
        )
    execution = (
        service.get_execution(row.execution_id) if row.execution_id is not None
        else None
    )
    dispatch_started = (
        row.status == "executing"
        and (execution is None or execution.status is not ExecutionStatus.AUTHORIZED)
    )
    target = "unknown" if dispatch_started else "abandoned"
    event_type = (
        "operation_ledger_fenced" if target == "unknown"
        else "operation_ledger_abandoned"
    )
    evidence = row.external_state_evidence
    if target == "unknown" and evidence is None:
        evidence = {"reason": "expired_post_dispatch_owner"}
    with owned_transaction(service.connection):
        if execution is not None:
            if target == "unknown" and execution.status is ExecutionStatus.EXECUTING:
                service.mark_execution_unknown(
                    row.execution_id, actor=operator_id, request_id=request_id,
                )
            elif target == "abandoned" and execution.status is ExecutionStatus.AUTHORIZED:
                service.cancel_execution(
                    row.execution_id, reason="expired_gateway_owner_before_dispatch",
                    actor=operator_id, request_id=request_id,
                )
        fields: dict[str, Any] = {"status": target}
        if evidence is not None:
            fields["external_state_evidence_json"] = json.dumps(
                evidence, sort_keys=True, separators=(",", ":")
            )
        github_ledger.update(
            service.connection, row.identity,
            expected_fencing_token=row.fencing_token, **fields,
        )
        refreshed = github_ledger.load(service.connection, row.identity)
        assert refreshed is not None
        _github_audit(
            service.connection, event_type, refreshed,
            operator_id=operator_id, request_id=request_id,
        )
    return jsonify({**_serialize_github(refreshed), "request_id": request_id}), 200


@recovery_blueprint.get("/recovery/operations")
def list_recovery_operations():  # pylint: disable=too-many-return-statements
    request_id, _present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return rid_error
    operator, owner, auth_error = _authorize(request_id)
    if auth_error is not None:
        return auth_error
    project_id, scope_error = _project_scope(request_id)
    if scope_error is not None:
        return scope_error
    service, service_error = _services(request_id)
    if service_error is not None:
        return service_error
    status = request.args.get("status", "all")
    try:
        limit = int(request.args.get("limit", "100"))
    except ValueError:
        return request_id_error(400, "invalid_request", "limit must be an integer", request_id)
    if status not in {"all", "unknown", "stuck"} or not 1 <= limit <= 1000:
        return request_id_error(400, "invalid_request", "Recovery filter is invalid", request_id)
    rows = list_recovery_candidates(
        service.connection, principal_id=owner.id, project_id=project_id,
        status=status, limit=limit,
    )
    # The row is already in hand; asking `_candidate` would re-resolve it from
    # its own opaque reference, re-listing the whole ledger to do so.
    rows = [
        row for row in rows
        if _candidate_is_visible(service.connection, owner.id, project_id, row)
    ]
    github_rows = github_ledger.list_recovery_candidates(
        service.connection, principal_id=owner.id, project_id=project_id,
        status=status, limit=limit,
    )
    github_rows = [
        row for row in github_rows
        if _github_candidate_is_visible(service.connection, owner.id, row)
    ]
    serialized = (
        [_serialize(row) for row in rows]
        + [_serialize_github(row) for row in github_rows]
    )[:limit]
    try:
        with owned_transaction(service.connection):
            _list_audit(
                service.connection, operator_id=operator.id,
                principal_id=owner.id, project_id=project_id, status=status,
                result_count=len(serialized), request_id=request_id,
            )
    except sqlite3.Error:
        return request_id_error(500, "audit_failed",
                                "Recovery access could not be audited", request_id)
    return jsonify({"operations": serialized,
                    "request_id": request_id}), 200


@recovery_blueprint.get("/recovery/operations/<reference>")
def inspect_recovery_operation(reference: str):  # pylint: disable=too-many-return-statements
    request_id, _present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return rid_error
    operator, owner, auth_error = _authorize(request_id)
    if auth_error is not None:
        return auth_error
    project_id, scope_error = _project_scope(request_id)
    if scope_error is not None:
        return scope_error
    service, service_error = _services(request_id)
    if service_error is not None:
        return service_error
    source, row = _find_candidate(
        service.connection, owner.id, project_id, reference
    )
    if row is None:
        return request_id_error(404, "recovery_operation_not_found",
                                "Recovery operation not found", request_id)
    try:
        with owned_transaction(service.connection):
            audit = _github_audit if source == "github" else _ledger_audit
            audit(service.connection, "recovery_operation_inspected", row,
                  operator_id=operator.id, request_id=request_id)
    except sqlite3.Error:
        return request_id_error(500, "audit_failed",
                                "Recovery access could not be audited", request_id)
    serialized = _serialize_github(row) if source == "github" else _serialize(row)
    return jsonify({**serialized, "request_id": request_id}), 200


@recovery_blueprint.get("/recovery/operations/<reference>/evidence")
def observe_recovery_evidence(reference: str):
    # pylint: disable=too-many-return-statements,too-many-locals
    """Return one fresh bounded descriptor from the server-owned read verifier."""
    request_id, _present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return rid_error
    operator, owner, auth_error = _authorize(request_id)
    if auth_error is not None:
        return auth_error
    project_id, scope_error = _project_scope(request_id)
    if scope_error is not None:
        return scope_error
    service, service_error = _services(request_id)
    if service_error is not None:
        return service_error
    source, row = _find_candidate(
        service.connection, owner.id, project_id, reference
    )
    if row is None:
        return request_id_error(
            404, "recovery_operation_not_found", "Recovery operation not found", request_id,
        )
    if source != "github" or row.status != "unknown" or row.execution_id is None:
        return request_id_error(
            409, "recovery_evidence_unavailable",
            "Fresh provider evidence is unavailable for this operation", request_id,
        )
    verifier = current_app.config.get("VOSCUS_RECOVERY_EVIDENCE_VERIFIER")
    inspect = getattr(verifier, "inspect", None)
    if not callable(verifier) or not callable(inspect):
        return request_id_error(
            503, "recovery_evidence_verifier_unavailable",
            "Trusted recovery evidence verification is unavailable", request_id,
        )
    try:
        observation = inspect(_evidence_context(source, row, outcome=None))
    except Exception:  # pylint: disable=broad-except
        _log.error(
            "voscus.recovery.evidence_observation_failed",
            extra={"request_id": request_id},
        )
        return request_id_error(
            503, "recovery_evidence_verification_failed",
            "Trusted recovery evidence verification failed", request_id,
        )
    if observation is None or observation.outcome not in {"succeeded", "failed"}:
        return request_id_error(
            409, "recovery_evidence_inconclusive",
            "Fresh provider evidence is inconclusive", request_id,
        )
    evidence = _parse_evidence(observation.descriptor())
    if evidence is None:
        return request_id_error(
            503, "recovery_evidence_verification_failed",
            "Trusted recovery evidence was malformed", request_id,
        )
    try:
        with owned_transaction(service.connection):
            _github_audit(
                service.connection, "recovery_operation_inspected", row,
                operator_id=operator.id, request_id=request_id,
                evidence={**evidence, "outcome": observation.outcome},
            )
    except sqlite3.Error:
        return request_id_error(
            500, "audit_failed", "Recovery access could not be audited", request_id,
        )
    return jsonify({
        "operation_ref": reference, "outcome": observation.outcome,
        "evidence": evidence, "request_id": request_id,
    }), 200


@recovery_blueprint.post("/recovery/operations/<reference>/reconcile")
def reconcile_recovery_operation(reference: str):
    # pylint: disable=too-many-return-statements,too-many-locals,too-many-branches
    """Probe UNKNOWN or conservatively disposition one expired owner."""
    request_id, _present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return rid_error
    operator, owner, auth_error = _authorize(request_id)
    if auth_error is not None:
        return auth_error
    project_id, scope_error = _project_scope(request_id)
    if scope_error is not None:
        return scope_error
    service, service_error = _services(request_id)
    if service_error is not None:
        return service_error
    source, row = _find_candidate(
        service.connection, owner.id, project_id, reference
    )
    if row is None:
        return request_id_error(404, "recovery_operation_not_found",
                                "Recovery operation not found", request_id)
    now = datetime.now(timezone.utc)
    try:
        if source == "github":
            return _reconcile_github(
                service, row, operator_id=operator.id, request_id=request_id,
            )
        if row.status == LedgerStatus.UNKNOWN:
            if row.execution_id is None:
                return request_id_error(409, "execution_link_missing",
                                        "Unknown operation has no execution link", request_id)
            service.reconcile_execution(
                row.execution_id, observed_outcome=ExecutionStatus.UNKNOWN,
                evidence=row.external_state_evidence or {"source": "ledger"},
                actor=operator.id, request_id=request_id,
            )
            refreshed = _candidate(service.connection, owner.id, project_id, reference)
            assert refreshed is not None
            return jsonify({**_serialize(refreshed), "request_id": request_id}), 200

        if row.status not in _ACTIVE or row.lease_is_live(now):
            return request_id_error(409, "operation_not_reconcilable",
                                    "Operation is not currently reconcilable", request_id)
        if row.may_resume_automatically():
            if row.abandon_deadline is None or _parse_ledger_timestamp(
                row.abandon_deadline
            ) > now:
                return request_id_error(409, "operation_awaiting_resume",
                                        "Operation is still within its resume window", request_id)
            target = LedgerStatus.ABANDONED
            event_type = "operation_ledger_abandoned"
        else:
            target = LedgerStatus.UNKNOWN
            event_type = "operation_ledger_fenced"
        with owned_transaction(service.connection):
            moved = transition(
                service.connection, row, to_status=target,
                expected_fencing_token=row.fencing_token, now=now,
            )
            _ledger_audit(
                service.connection, event_type, moved, operator_id=operator.id,
                request_id=request_id,
            )
        return jsonify({**_serialize(moved), "request_id": request_id}), 200
    except (sqlite3.Error, ValueError, RuntimeError):
        _log.error("voscus.recovery.reconcile_failed", extra={"request_id": request_id})
        return request_id_error(500, "internal_error", "An internal error occurred", request_id)


@recovery_blueprint.post("/recovery/operations/<reference>/resolve")
def resolve_recovery_operation(reference: str):
    # pylint: disable=too-many-return-statements,too-many-locals,too-many-branches
    """Resolve UNKNOWN from a named operator's bounded evidence descriptor."""
    request_id, _present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return rid_error
    operator, owner, auth_error = _authorize(request_id)
    if auth_error is not None:
        return auth_error
    project_id, scope_error = _project_scope(request_id)
    if scope_error is not None:
        return scope_error
    service, service_error = _services(request_id)
    if service_error is not None:
        return service_error
    req = load_json_object_request(required_fields=("outcome", "reason", "evidence"))
    if req.error is not None:
        return inject_request_id(req.error, request_id)
    data = req.data
    assert data is not None
    if set(data) != {"outcome", "reason", "evidence"}:
        return request_id_error(400, "invalid_request",
                                "Request contains unsupported fields", request_id)
    outcome = data.get("outcome")
    reason = data.get("reason")
    evidence = _parse_evidence(data.get("evidence"))
    if outcome not in {"succeeded", "failed"}:
        return request_id_error(400, "invalid_request", "Outcome is invalid", request_id)
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 500 or evidence is None:
        return request_id_error(400, "invalid_request",
                                "Reason or evidence is invalid", request_id)
    source, row = _find_candidate(
        service.connection, owner.id, project_id, reference
    )
    if row is None:
        return request_id_error(404, "recovery_operation_not_found",
                                "Recovery operation not found", request_id)
    if str(row.status) != str(LedgerStatus.UNKNOWN) or row.execution_id is None:
        return request_id_error(409, "operation_not_resolvable",
                                "Only execution-linked unknown operations resolve", request_id)
    verifier_id, verification_error = _verify_evidence(
        source=source, row=row, outcome=outcome, evidence=evidence,
        request_id=request_id,
    )
    if verification_error is not None:
        return verification_error
    assert verifier_id is not None
    observed = (ExecutionStatus.SUCCEEDED if outcome == "succeeded"
                else ExecutionStatus.FAILED)
    safe_evidence = {**evidence, "verified_by": verifier_id,
                     "reason_sha256": hashlib.sha256(
        reason.strip().encode("utf-8")
    ).hexdigest(), "operator_id": operator.id}
    try:
        with owned_transaction(service.connection):
            execution = service.reconcile_execution(
                row.execution_id, observed_outcome=observed,
                result_summary="Resolved from operator-reviewed evidence"
                if observed is ExecutionStatus.SUCCEEDED else None,
                failure_code="operator_evidence_resolution"
                if observed is ExecutionStatus.FAILED else None,
                failure_summary="Resolved from operator-reviewed evidence"
                if observed is ExecutionStatus.FAILED else None,
                evidence=safe_evidence, actor=operator.id, request_id=request_id,
            )
            if source == "github":
                github_ledger.update(
                    service.connection, row.identity, status=outcome,
                    external_state_evidence_json=json.dumps(
                        safe_evidence, sort_keys=True, separators=(",", ":")
                    ),
                    expected_fencing_token=row.fencing_token,
                )
                moved = github_ledger.load(service.connection, row.identity)
                assert moved is not None
                _github_audit(
                    service.connection, "operation_ledger_responded", moved,
                    operator_id=operator.id, request_id=request_id,
                    evidence=safe_evidence,
                )
            else:
                moved = transition(
                    service.connection, row, to_status=outcome,
                    expected_fencing_token=row.fencing_token,
                    external_state_evidence=safe_evidence,
                )
                _ledger_audit(
                    service.connection, "operation_ledger_responded", moved,
                    operator_id=operator.id, request_id=request_id,
                    evidence=safe_evidence,
                )
    except (sqlite3.Error, ValueError, RuntimeError):
        _log.error("voscus.recovery.resolve_failed", extra={"request_id": request_id})
        return request_id_error(409, "recovery_conflict",
                                "Recovery state changed before resolution", request_id)
    serialized = (_serialize_github(moved) if source == "github"
                  else _serialize(moved))
    return jsonify({**serialized, "execution_status": execution.status.value,
                    "request_id": request_id}), 200
