"""Decision evaluation endpoint."""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3

from flask import Blueprint, current_app, jsonify, request
from werkzeug.exceptions import RequestEntityTooLarge

from voscus.db import DatabaseService, domain_store
from voscus.db.errors import HierarchyError, TerminalLifecycleLinkError
from voscus.db.lifecycle_service import (
    LifecycleNotFoundError,
    LifecycleTransitionError,
    SessionRunLifecycleService,
)
from voscus.db.operation_ledger import (
    LedgerConflictError,
    LedgerStatus,
    ReservedScopeError,
    claim as ledger_claim,
    release as ledger_release,
    safe_outcome_envelope,
    transition as ledger_transition,
)
from voscus.db.store import DatabaseError, append_audit_event
from voscus.db.txn import owned_transaction
from voscus.payload_safety import assess_payload_safety
from voscus.engine.action_schema import ActionValidationError, build_action_from_agent_input
from voscus.engine.blast_radius import BlastRadiusError
from voscus.engine.orchestrator import EvaluationContext, evaluate_action
from voscus.engine.policy_engine import PolicyEvaluationStats
from voscus.policy_provider import PolicyProvider
from voscus.routes.support import (
    ENGINE_EVALUATION_ERRORS,
    apply_body_request_id,
    check_agent_api_key,
    error_response,
    inject_request_id,
    load_json_object_request,
    hierarchy_conflict_error,
    read_project_key,
    request_id_error,
    require_agent_for_action,
    resolve_header_request_id,
)

_log = logging.getLogger(__name__)

decisions_blueprint = Blueprint("decisions", __name__)

# Aliases retained so existing call sites / test patch targets are unaffected
# by the move of these helpers into routes/support.py.
_inject_rid = inject_request_id
_make_rid_error = request_id_error


@decisions_blueprint.errorhandler(RequestEntityTooLarge)
def handle_request_entity_too_large(_: RequestEntityTooLarge):
    return error_response(413, "payload_too_large", "Request payload is too large")


# The ledger operation name for this endpoint. Scoping the key by endpoint means
# the same client-generated key used against a different endpoint is a different
# operation, not a spurious conflict.
_LEDGER_OPERATION = "POST /decisions"

# Idempotency-Key is caller-supplied and lands in a durable primary key, so it
# is bounded here rather than trusted.
_MAX_IDEMPOTENCY_KEY_LENGTH = 256


def _canonical_request_fingerprint(action_data: object) -> str:
    """Stable digest of the semantic request.

    Deliberately excludes request ids and any generated timestamp: a retry of
    the same logical request must fingerprint identically, or replay would never
    trigger and every retry would create a second decision — the exact defect
    the audit reproduced.
    """
    material = json.dumps(action_data, sort_keys=True, separators=(",", ":"),
                          default=str)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _idempotency_key() -> tuple[str | None, str | None]:
    """Return a required, bounded printable-ASCII key or an error code."""
    raw = request.headers.get("Idempotency-Key")
    if raw is None:
        return None, "idempotency_key_required"
    key = raw.strip()
    if not key:
        return None, "idempotency_key_required"
    if (len(key) > _MAX_IDEMPOTENCY_KEY_LENGTH
            or not key.isascii() or not key.isprintable()):
        return None, "invalid_idempotency_key"
    return key, None


def _replay_response(envelope: dict, request_id: str):
    """Rebuild the stored response for a replayed request.

    Replay covers errors and non-2xx as well as successes; a retry that only
    replayed 200s would re-run the work behind a 4xx.
    """
    status = int(envelope.get("status_code") or 200)
    if envelope.get("kind") == "error":
        return _make_rid_error(
            status,
            envelope.get("error_code") or "request_failed",
            envelope.get("error_message_public") or "The original request failed.",
            request_id,
        )
    body = dict(envelope.get("result") or {})
    body["request_id"] = request_id
    body["idempotent_replay"] = True
    return jsonify(body), status


def _claim_idempotency(  # pylint: disable=too-many-return-statements
    svc: DatabaseService, semantic_request: object, *, principal_id: str,
    project_id: str | None, request_id: str,
):
    """Claim the operation for this request.

    Returns ``(ledger_row, response)``. Exactly one is non-None: a row means
    this caller owns the operation and should proceed; a response means the
    request is already answered (replay), already in flight, or in conflict.
    The endpoint has no keyless path: every persisted evaluation is one durable
    logical mutation.
    """
    idem_key, idem_error = _idempotency_key()
    if idem_error is not None:
        message = (
            "Idempotency-Key is required"
            if idem_error == "idempotency_key_required"
            else "Idempotency-Key is invalid"
        )
        return None, _make_rid_error(400, idem_error, message, request_id)
    assert idem_key is not None

    try:
        with svc.connection:
            result = ledger_claim(
                svc.connection,
                principal_id=principal_id,
                project_id=project_id,
                operation=_LEDGER_OPERATION,
                idempotency_key=idem_key,
                request_fingerprint=_canonical_request_fingerprint(semantic_request),
                actor_id=principal_id,
                lease_owner=f"decisions:{request_id}",
            )
    except LedgerConflictError:
        # Same key, different request. Never serve the old answer to a new
        # question.
        return None, _make_rid_error(
            409, "idempotency_key_conflict",
            "This Idempotency-Key was already used with a different request.",
            request_id,
        )
    except ReservedScopeError:
        return None, _make_rid_error(
            400, "invalid_request",
            "The authenticated principal uses a reserved namespace.", request_id,
        )
    except (DatabaseError, sqlite3.Error) as exc:
        _log.error(
            "voscus.decisions.ledger_unavailable",
            extra={"request_id": request_id, "exception_type": type(exc).__name__},
        )
        return None, _make_rid_error(
            503, "ledger_unavailable", "Idempotency ledger is unavailable", request_id,
        )

    if result.replayed:
        envelope = result.row.outcome_envelope
        if envelope is not None:
            return None, _replay_response(envelope, request_id)
        # Terminal with no stored envelope should not happen. Report it as
        # in-flight rather than re-running work that may already have completed.
        return None, _in_progress(request_id)
    if not result.owned:
        # A live owner holds it, or it is blocked pending reconciliation.
        return None, _in_progress(request_id)
    return result.row, None


def _in_progress(request_id: str):
    return _make_rid_error(
        409, "request_in_progress",
        "The original request is still being processed.", request_id,
    )


def _reject_unsafe_payload(action_data: object, request_id: str):
    """Refuse a payload that must not reach durable storage. None means safe.

    Rejects rather than redacts: a redacted secret still persists its shape and
    location, and the audit log is append-only so a first-pass mistake is
    permanent. The caller still holds the payload and can resubmit without the
    credential.
    """
    if not isinstance(action_data, dict):
        return None  # shape errors are the schema validator's job
    verdict = assess_payload_safety(action_data.get("payload"))
    if verdict.safe:
        return None

    # Audited WITHOUT the payload, the matched value, or its location — only the
    # rejection code and the credential TYPES. This event legitimately carries
    # no action_id: no action is built precisely so nothing is persisted.
    svc: DatabaseService | None = current_app.config.get("VOSCUS_DB_SERVICE")
    if svc is not None:
        try:
            with svc.connection:
                append_audit_event(
                    svc.connection,
                    event_type="payload_rejected_unsafe",
                    actor_type="system",
                    actor_id="voscus-core",
                    metadata=verdict.audit_metadata,
                )
        except (DatabaseError, sqlite3.Error):
            # The rejection stands regardless: failing to record it must never
            # turn into accepting the payload.
            _log.error(
                "voscus.decisions.payload_rejection_audit_failed",
                extra={"request_id": request_id, "rejection_code": verdict.code},
            )
    _log.warning(
        "voscus.decisions.payload_rejected",
        extra={"request_id": request_id, "rejection_code": verdict.code},
    )
    return _make_rid_error(400, verdict.code, verdict.message, request_id)


def _optional_link(data: dict, field: str, request_id: str):
    value = data.get(field)
    if value is None:
        return None, None
    if not isinstance(value, str) or not value.strip():
        return None, _make_rid_error(
            400, "invalid_request", f"{field} must be a non-empty string", request_id,
        )
    return value, None


@decisions_blueprint.post("/decisions")
# Sequential HTTP validation ladder; extracting helpers would split the
# request_id/auth invariants documented inline.
def create_decision():  # pylint: disable=too-many-return-statements,too-many-locals,too-many-branches,too-many-statements
    # --- Step 1: Extract/validate request_id from header BEFORE auth ---
    # This ensures every response — including auth failures — carries a stable request_id.
    request_id, header_present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return rid_error

    # --- Auth ---
    auth_result = check_agent_api_key()
    if auth_result.error is not None:
        return _inject_rid(auth_result.error, request_id)

    # Reject keyless mutations before parsing, policy evaluation, or any audit
    # write. The ledger claim below remains the concurrency authority.
    _idem_key, idem_error = _idempotency_key()
    if idem_error is not None:
        message = (
            "Idempotency-Key is required"
            if idem_error == "idempotency_key_required"
            else "Idempotency-Key is invalid"
        )
        return _make_rid_error(400, idem_error, message, request_id)

    # --- Parse body ---
    request_result = load_json_object_request(required_fields=("action",))
    if request_result.error is not None:
        return _inject_rid(request_result.error, request_id)
    data = request_result.data
    assert data is not None
    assert auth_result.principal is not None

    # --- Step 2: Body request_id override (only when header was absent) ---
    if not header_present:
        request_id, body_rid_error = apply_body_request_id(data, request_id)
        if body_rid_error is not None:
            return body_rid_error

    # /decisions additionally accepts authenticated lifecycle linkage. Preview
    # /evaluate retains the smaller shared allowlist and cannot claim lineage.
    if set(data) - {"action", "request_id", "session_id", "run_id"}:
        return _make_rid_error(
            400, "invalid_request", "Request contains unsupported fields", request_id,
        )

    # --- Agent authorization ---
    action_data = data["action"]
    authorization = require_agent_for_action(auth_result.principal, action_data)
    if authorization.error is not None:
        return _inject_rid(authorization.error, request_id)

    # --- Pre-persistence payload safety (audit: generic payloads persist) ---
    # This runs BEFORE persist_evaluation. The payload_contains_regex POLICY
    # condition cannot close this gap: it fires during evaluation, by which
    # point the payload is already headed for the action row and the audit
    # metadata — including on BLOCK — and a deployment whose policy omits that
    # rule has no protection at all.
    safety_error = _reject_unsafe_payload(action_data, request_id)
    if safety_error is not None:
        return safety_error

    session_id, link_error = _optional_link(data, "session_id", request_id)
    if link_error is not None:
        return link_error
    run_id, link_error = _optional_link(data, "run_id", request_id)
    if link_error is not None:
        return link_error
    project_scope, header_error = read_project_key(request_id)
    if header_error is not None:
        return header_error
    lifecycle: SessionRunLifecycleService | None = current_app.config.get(
        "VOSCUS_LIFECYCLE_SERVICE"
    )
    try:
        hierarchy = (
            lifecycle.resolve_hierarchy(
                agent_id=auth_result.principal.id, project_scope=project_scope,
                session_id=session_id, run_id=run_id, require_active=False,
            )
            if lifecycle is not None else (None, None, None)
        )
    except HierarchyError as exc:
        # 409 incomplete_hierarchy / hierarchy_mismatch. Replaces the old
        # 400 invalid_lifecycle_link and the 404 this route returned for a
        # session/run mismatch, so every route now answers alike.
        return hierarchy_conflict_error(exc, request_id)
    except LifecycleNotFoundError:
        # Still non-disclosing: the caller is not authorized for an id here.
        return _make_rid_error(404, "lifecycle_not_found", "Resource not found", request_id)
    except (LifecycleTransitionError, ReservedScopeError):
        return _make_rid_error(
            400, "invalid_lifecycle_link", "Lifecycle linkage is invalid", request_id,
        )
    if (session_id is not None or run_id is not None) and lifecycle is None:
        return _make_rid_error(
            503, "lifecycle_unavailable", "Lifecycle service is unavailable", request_id,
        )

    # --- Idempotency (audit P1-04: the header was read by the SDK and ignored
    # here, so a lost response followed by a retry created a second decision) ---
    svc_for_ledger: DatabaseService | None = current_app.config.get("VOSCUS_DB_SERVICE")
    if svc_for_ledger is None:
        return _make_rid_error(
            503, "db_not_configured", "Database service is not available", request_id
        )
    ledger_row, ledger_response = _claim_idempotency(
        svc_for_ledger,
        {"action": action_data, "session_id": session_id, "run_id": run_id},
        principal_id=auth_result.principal.id, project_id=project_scope,
        request_id=request_id,
    )
    if ledger_response is not None:
        return ledger_response

    if lifecycle is not None and session_id is not None:
        try:
            hierarchy = lifecycle.resolve_hierarchy(
                agent_id=auth_result.principal.id, project_scope=project_scope,
                session_id=session_id, run_id=run_id, require_active=True,
            )
        except (HierarchyError, LifecycleNotFoundError, LifecycleTransitionError) as exc:
            if ledger_row is not None:
                _release_ledger_after_transient_failure(
                    svc_for_ledger, ledger_row, request_id,
                )
            if isinstance(exc, HierarchyError):
                return hierarchy_conflict_error(exc, request_id)
            return _make_rid_error(
                409, "invalid_lifecycle_transition",
                "The linked lifecycle is not active", request_id,
            )

    # --- Policy evaluation ---
    provider: PolicyProvider | None = current_app.config.get("VOSCUS_POLICY_PROVIDER")
    if provider is None:
        return _make_rid_error(503, "policy_not_loaded", "Policy set is not loaded", request_id)
    policy_set = provider.get()
    policy_stats = PolicyEvaluationStats()

    # Construction and evaluation use SEPARATE exception scopes: a
    # BlastRadiusError raised while building the Action (a caller-controlled
    # validation failure) must stay 400. A BlastRadiusError raised during
    # evaluate_action() (a runtime engine failure) is a server-side problem —
    # sharing one scope with the construction handler would misclassify it.
    try:
        action = build_action_from_agent_input(action_data)
    # ActionValidationError and BlastRadiusError produce structured field-validation
    # messages that are safe for client exposure. If these types ever acquire rich
    # messages containing internal state, sanitize str(exc) here.
    except (ActionValidationError, BlastRadiusError) as exc:
        return _make_rid_error(400, "invalid_action", str(exc), request_id)

    try:
        result = evaluate_action(
            action=action,
            policy_set=policy_set,
            context=EvaluationContext(policy_stats=policy_stats),
        )
    except ENGINE_EVALUATION_ERRORS as exc:
        # Metadata-only: the redaction guarantee covers logs, not just the
        # HTTP response. Never log the exception message or a traceback.
        _log.error(
            "voscus.decisions.engine_failure",
            extra={
                "request_id": request_id,
                "action_id": str(action.id),
                "exception_type": type(exc).__name__,
            },
        )
        return _make_rid_error(500, "engine_error", "Decision engine failed", request_id)

    # --- Persistence ---
    svc: DatabaseService | None = current_app.config.get("VOSCUS_DB_SERVICE")
    if svc is None:
        return _make_rid_error(
            503, "db_not_configured", "Database service is not available", request_id
        )
    try:
        # The complete EvaluationResult carries its own facts_source — the audit
        # record and the API response are derived from the same object. The
        # server-assigned action_id/decision_id are returned to the caller so the
        # decision -> execution handoff is fully API-driven (no client DB access).
        with owned_transaction(svc.connection):
            # Serialize the authoritative lifecycle recheck with hierarchy
            # linkage. The earlier check gives a fast client error; this one
            # closes termination-between-check-and-persist across processes.
            svc.connection.execute("BEGIN IMMEDIATE")
            if lifecycle is not None and session_id is not None:
                hierarchy = lifecycle.resolve_hierarchy(
                    agent_id=auth_result.principal.id, project_scope=project_scope,
                    session_id=session_id, run_id=run_id, require_active=True,
                )
            action_id, decision_id, escalation_id = svc.persist_evaluation(
                action=action,
                evaluation=result,
                request_id=request_id,
            )
            project_id, linked_session_id, linked_run_id = hierarchy
            # resolve_hierarchy now returns all-three or none, so testing the
            # run is testing full linkage. This transaction already spans
            # persist + audit + link (D9), so a failure here rolls back the
            # Action's creation evidence with it.
            if linked_run_id is not None:
                domain_store.link_action_hierarchy(
                    svc.connection, action_id, project_id=project_id,
                    session_id=linked_session_id, run_id=linked_run_id,
                )
                domain_store.link_decision_hierarchy(
                    svc.connection, decision_id, project_id=project_id,
                    session_id=linked_session_id, run_id=linked_run_id,
                )
            response_body = result.to_dict()
            response_body["action_id"] = action_id
            response_body["decision_id"] = decision_id
            # The pending approval this ESCALATE created (None for every other
            # outcome), straight from the same persist result -- so an agent can
            # wait on its own approval without an out-of-band lookup. Set before
            # the ledger stores the body, so an idempotent replay returns it too.
            response_body["approval_id"] = escalation_id
            response_body["request_id"] = request_id
            if ledger_row is not None:
                _finalize_ledger(
                    svc, ledger_row,
                    response_body=response_body,
                    policy_outcome=result.decision_result.decision.value,
                    action_id=action_id, decision_id=decision_id,
                )
    # A hierarchy conflict is a CLIENT error, not a persistence outage, so it is
    # caught ahead of the broad handler below. The owning transaction has
    # already unwound by the time we get here, which is exactly what lets the
    # rejection audit commit independently (docs/phase2-scope.md 10.6 D8) —
    # appending it inside that transaction would roll it back with the write.
    except HierarchyError as exc:
        if ledger_row is not None:
            _release_ledger_after_transient_failure(
                svc_for_ledger, ledger_row, request_id
            )
        try:
            domain_store.audit_hierarchy_rejection(
                svc.connection, reason=exc.code,
                attempted=hierarchy, request_id=request_id,
            )
        except (DatabaseError, sqlite3.Error):
            # The rejection stands regardless: failing to record it must never
            # turn into accepting the linkage.
            _log.error(
                "voscus.decisions.hierarchy_rejection_audit_failed",
                extra={"request_id": request_id, "reason": exc.code},
            )
        return hierarchy_conflict_error(exc, request_id)
    # Defence in depth. This route rechecks the lifecycle inside the same
    # BEGIN IMMEDIATE transaction that links, so no other writer can close the
    # Session in between and _link_hierarchy's own guard should be unreachable
    # here. If it ever does fire, it is a client-side lifecycle conflict and
    # must say so -- falling through to the handler below would answer 503
    # "persistence unavailable", which is both untrue and an invitation to
    # retry a request that can never succeed.
    except TerminalLifecycleLinkError as exc:
        if ledger_row is not None:
            _release_ledger_after_transient_failure(
                svc_for_ledger, ledger_row, request_id
            )
        return _make_rid_error(
            409, exc.code, "The linked lifecycle is not active", request_id,
        )
    # Fail closed on ANY persistence failure: a 200 must guarantee durability.
    except Exception as exc:  # pylint: disable=broad-except
        _log.error(
            "voscus.decisions.persistence_error",
            extra={
                "request_id": request_id,
                "action_id": str(action.id),
                "exception_type": type(exc).__name__,
            },
        )
        if ledger_row is not None:
            _release_ledger_after_transient_failure(
                svc_for_ledger, ledger_row, request_id
            )
        return _make_rid_error(
            503, "persistence_unavailable",
            "Decision persistence is temporarily unavailable", request_id,
        )
    return jsonify(response_body), 200


def _finalize_ledger(  # pylint: disable=too-many-arguments
    svc: DatabaseService, ledger_row, *,
    response_body: dict, policy_outcome: str,
    action_id: str, decision_id: str,
) -> None:
    """Record the terminal ledger state so a retry replays instead of re-running.

    A failure here is deliberately NOT fatal to the request: the decision is
    already durably persisted and the caller is entitled to its 200. The cost of
    a missed finalize is that a retry sees an active row and gets 409 until the
    lease expires — inconvenient, and strictly safer than either failing a
    completed request or leaving the key replayable with no stored answer.
    """
    envelope = safe_outcome_envelope(
        kind="result", status_code=200, result=dict(response_body),
        action_id=action_id, decision_id=decision_id,
        policy_outcome=policy_outcome,
    )
    # The stored envelope must not carry a per-attempt request id: a replay
    # gets its own, and echoing the original would misattribute the response.
    envelope["result"].pop("request_id", None)
    evaluated = ledger_transition(
        svc.connection, ledger_row,
        to_status=LedgerStatus.EVALUATED,
        expected_fencing_token=ledger_row.fencing_token,
        policy_outcome=policy_outcome,
        action_id=action_id, decision_id=decision_id,
    )
    ledger_transition(
        svc.connection, evaluated,
        to_status=LedgerStatus.RESPONDED,
        expected_fencing_token=evaluated.fencing_token,
        outcome_envelope=envelope,
    )


def _release_ledger_after_transient_failure(
    svc: DatabaseService, ledger_row, request_id: str,
) -> None:
    """Best-effort release after the atomic persistence transaction rolls back."""
    try:
        with svc.connection:
            ledger_release(
                svc.connection, ledger_row,
                expected_fencing_token=ledger_row.fencing_token,
            )
    except Exception as exc:  # pylint: disable=broad-except
        _log.error(
            "voscus.decisions.ledger_release_failed",
            extra={"request_id": request_id, "exception_type": type(exc).__name__},
        )
