"""Execution lifecycle endpoints — create, transition, and read executions.

Thin HTTP surface over the authoritative :class:`ExecutionService`. Routes own
request parsing, strict field validation, agent+action ownership, and error
mapping only — they NEVER decide execution state, reproduce the transition
matrix, manage transactions, or write audit events (all owned by the service).

Wire contract mirrors the shipped ``voscus_sdk`` executions resource:

- ``POST /actions/<action_id>/executions`` — create a PENDING execution
  (``Idempotency-Key`` deduped; 201 new, 200 idempotent replay, ``Location`` on both).
- ``PATCH /executions/<execution_id>`` — apply ONE transition, selected by the
  ``{"transition": <verb>}`` body field (server-owned CAS; no ``expected_status``).
- ``GET /executions/<execution_id>`` — fetch the canonical execution record.

Reconciliation is deliberately absent from the agent transition surface: an
agent cannot supply the evidence that resolves its own uncertain mutation.
Named operators use the separately authenticated recovery API.

Request IDs are header-only (``X-Request-ID``); a body ``request_id`` is rejected
as an unknown field. Transition-time ``metadata`` is not supported (metadata is
create-only); ``mark_timed_out``/``mark_unknown`` accept no result/evidence fields.
"""

from __future__ import annotations

import logging
import sqlite3
from dataclasses import dataclass
from typing import Any, Callable
from uuid import uuid4

from flask import Blueprint, current_app, jsonify, request
from werkzeug.exceptions import RequestEntityTooLarge

from voscus.domain_model.common import format_utc
from voscus.approvals.authorization import (
    ApprovalAlreadyConsumedError,
    ApprovalAuthorizationError,
    ApprovalBindingMismatchError,
    ApprovalCancelledForAuthorizationError,
    ApprovalCapabilityUnrecoverableError,
    ApprovalConditionsUnsupportedError,
    ApprovalExpiredForAuthorizationError,
    ApprovalNotAuthorizableError,
    ApprovalPolicyMismatchError,
    ApprovalProvenanceError,
    ApprovalRejectedForAuthorizationError,
    ApprovalSupersededError,
)
from voscus.db import domain_store
from voscus.db.execution_authorization import authorize_execution_atomically
from voscus.db.errors import (
    ApprovalExpiredError,
    ApprovalRequiredError,
    ExecutionDeadlineExceededError,
    ExecutionAttemptConflictError,
    ExecutionLeaseBusyError,
    ExecutionLeaseFencedError,
    ExecutionNotAuthorizedError,
    ExecutionNotFoundError,
    ExecutionOutcomeUnknownError,
    ExecutionServiceError,
    ExecutionStaleStateError,
    ExecutionTransitionError,
    IdempotencyConflictError,
    ReauthorizationRequiredError,
)
from voscus.db.execution_service import ExecutionLease, ExecutionService
from voscus.db.store import DatabaseError
from voscus.domain_model.action import Action
from voscus.domain_model.enums import AuthorizationDisposition
from voscus.domain_model.execution import ExecutionValidationError
from voscus.domain_model.relationships import authorization_disposition
from voscus.routes.support import (
    check_agent_api_key,
    error_response,
    inject_request_id,
    load_json_object_request,
    request_id_error,
    resolve_header_request_id,
)

_log = logging.getLogger(__name__)

executions_blueprint = Blueprint("executions", __name__)

IDEMPOTENCY_KEY_HEADER = "Idempotency-Key"

# POST create top-level schema. request_id is deliberately absent (header-only).
_CREATE_REQUIRED_FIELDS: tuple[str, ...] = ("executor_type", "executor_id", "decision_id")
_CREATE_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {"executor_type", "executor_id", "decision_id", "approval_id", "project_id", "metadata"}
)

# Service exceptions → (HTTP status, canonical code, safe fixed message). Ordered
# most-specific first so ExecutionStaleStateError is matched before its parent
# ExecutionTransitionError. Dispatch is by TYPE only — never str(exc).
_SERVICE_ERROR_MAP: tuple[tuple[type[Exception], int, str, str], ...] = (
    (ExecutionLeaseBusyError, 409, "execution_lease_busy",
     "Another worker owns a live execution lease."),
    (ExecutionLeaseFencedError, 409, "execution_lease_fenced",
     "The execution lease is stale, expired, or replaced."),
    (ExecutionDeadlineExceededError, 409, "execution_deadline_exceeded",
     "The execution deadline has elapsed."),
    (ExecutionOutcomeUnknownError, 409, "execution_outcome_unknown",
     "Possibly dispatched work cannot be reclaimed."),
    (ExecutionStaleStateError, 409, "stale_execution_state",
     "The execution state changed before the transition was applied."),
    (ExecutionAttemptConflictError, 409, "execution_attempt_conflict",
     "The logical execution attempt already exists."),
    (ExecutionNotFoundError, 404, "execution_not_found", "Execution not found."),
    (IdempotencyConflictError, 409, "idempotency_conflict",
     "The idempotency key maps to a different request."),
    (ApprovalExpiredError, 409, "approval_expired",
     "The approval authorizing this execution has expired."),
    (ApprovalRequiredError, 409, "approval_required",
     "An approved approval is required to authorize this execution."),
    (ReauthorizationRequiredError, 409, "reauthorization_required",
     "This execution requires reauthorization."),
    (ExecutionNotAuthorizedError, 403, "execution_not_authorized",
     "This execution is not authorized."),
    (ExecutionTransitionError, 409, "invalid_execution_transition",
     "The requested transition is not allowed from the execution's current state."),
)

# Approval-authorization failures. An approval is a SINGLE-USE execution
# authorization: once it has authorized one Execution it can never authorize
# another, and every other way it can fail to authorize is stated here rather
# than collapsed into one code. Same ordering rule as above — most specific
# first, matched by TYPE only.
_APPROVAL_ERROR_MAP: tuple[tuple[type[Exception], int, str, str], ...] = (
    (ApprovalAlreadyConsumedError, 409, "approval_already_consumed",
     "This approval has already authorized an execution."),
    (ApprovalSupersededError, 409, "approval_superseded",
     "This approval was superseded and can no longer authorize an execution."),
    (ApprovalPolicyMismatchError, 409, "approval_stale_policy",
     "The policy changed since this approval was granted."),
    (ApprovalConditionsUnsupportedError, 409, "approval_conditions_unsupported",
     "This approval carries conditions that cannot be verified."),
    (ApprovalProvenanceError, 403, "approval_provenance_unverified",
     "This approval lacks authenticated reviewer provenance."),
    (ApprovalCapabilityUnrecoverableError, 409, "approval_capability_unrecoverable",
     "This approval was spent on an execution that has already moved on."),
    (ApprovalBindingMismatchError, 409, "approval_binding_mismatch",
     "This approval does not authorize this execution's decision or action."),
    (ApprovalExpiredForAuthorizationError, 409, "approval_expired",
     "The approval authorizing this execution has expired."),
    (ApprovalRejectedForAuthorizationError, 409, "approval_rejected",
     "This approval was rejected."),
    (ApprovalCancelledForAuthorizationError, 409, "approval_cancelled",
     "This approval was cancelled."),
    (ApprovalNotAuthorizableError, 409, "approval_not_approved",
     "An approved approval is required to authorize this execution."),
    (ApprovalAuthorizationError, 409, "approval_not_authorizable",
     "This approval cannot authorize an execution."),
)


@executions_blueprint.errorhandler(RequestEntityTooLarge)
def _handle_request_entity_too_large(_: RequestEntityTooLarge):
    return error_response(413, "payload_too_large", "Request payload is too large")


class _BadRequest(Exception):
    """A route-level request-shape violation. Carries a client-safe message that
    never echoes an attacker-controlled value."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class _PolicyUnavailable(Exception):
    """No active policy version is available to bind an approval against."""


def _active_policy_version() -> str:
    """The policy version an approval must have been granted under.

    Resolved LAZILY, by the two verbs that spend or reuse an approval, never
    eagerly for the whole request. Reporting a completed, failed, cancelled or
    timed-out execution must keep working through a policy-provider outage —
    those transitions bind no authority, and refusing them would strand work
    that already ran.

    Fails closed for the verbs that do need it: an approval whose policy binding
    cannot be checked must not authorize anything.
    """
    provider = current_app.config.get("VOSCUS_POLICY_PROVIDER")
    if provider is None:
        raise _PolicyUnavailable("no policy provider is configured")
    version = provider.get().policy_version
    if not version:
        raise _PolicyUnavailable("the active policy has no version")
    return version


def _retry_binds_an_approval(conn: sqlite3.Connection, previous: Any) -> bool:
    """Whether retrying ``previous`` reuses an Approval, and so needs a policy.

    Derived from the parent Decision's disposition through the canonical
    ``authorization_disposition`` mapping — never from the presence of an
    ``approval_id``, which is a proxy rather than the rule.

    A missing Decision returns False deliberately: ``create_retry`` is the
    authority and already raises ``reauthorization_required`` for a Decision it
    cannot resolve. Pre-empting that with a policy error here would report the
    wrong cause.
    """
    decision = domain_store.load_decision(conn, previous.decision_id)
    if decision is None:
        return False
    return authorization_disposition(decision) is AuthorizationDisposition.ESCALATE


@dataclass(frozen=True, slots=True)
class _TransitionCtx:
    """Everything a transition handler may use. No handler reads the request."""

    svc: ExecutionService
    execution_id: str
    data: dict[str, Any]
    request_id: str
    principal_id: str


# ---------------------------------------------------------------------------
# Small typed-field validators (route structure only; never state rules)
# ---------------------------------------------------------------------------


def _check_allowed(data: dict[str, Any], extra: tuple[str, ...]) -> None:
    if set(data) - {"transition", *extra}:
        raise _BadRequest("Request contains unsupported fields")


def _req_str(data: dict[str, Any], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value:
        raise _BadRequest(f"{key} must be a non-empty string")
    return value


def _opt_str(data: dict[str, Any], key: str) -> str | None:
    if key not in data or data[key] is None:
        return None
    value = data[key]
    if not isinstance(value, str) or not value:
        raise _BadRequest(f"{key} must be a non-empty string")
    return value


def _opt_obj(data: dict[str, Any], key: str) -> dict[str, Any] | None:
    if key not in data or data[key] is None:
        return None
    value = data[key]
    if not isinstance(value, dict):
        raise _BadRequest(f"{key} must be a JSON object")
    return value


def _check_succeeded(data: dict[str, Any], *, expected: bool) -> None:
    """`succeeded` is a corroborating field the shipped SDK sends for
    complete/fail; if present it must agree with the verb, never be ignored."""
    if "succeeded" in data and data["succeeded"] is not None:
        value = data["succeeded"]
        if not isinstance(value, bool):
            raise _BadRequest("succeeded must be a boolean")
        if value is not expected:
            raise _BadRequest("succeeded does not match the transition")


# ---------------------------------------------------------------------------
# Shared route helpers
# ---------------------------------------------------------------------------


def _service(request_id: str):
    svc = current_app.config.get("VOSCUS_EXECUTION_SERVICE")
    if svc is None:
        return None, request_id_error(
            503, "db_not_configured", "Execution service is not available", request_id
        )
    return svc, None


def _load_owned_action(
    conn: sqlite3.Connection, principal_id: str, action_id: str, request_id: str
) -> tuple[Action | None, Any]:
    """Load the action and authorize the agent against its owner (agent_id).

    Ownership derives from the action's agent_id — the same link /decisions
    enforces. Returns (action, None) on success or (None, error_response).
    """
    try:
        result = ExecutionService(conn).load_owned_action(
            action_id, agent_id=principal_id,
        )
    except (DatabaseError, sqlite3.Error):
        _log.error(
            "voscus.executions.action_load_failed",
            extra={"request_id": request_id, "action_id": action_id},
        )
        return None, request_id_error(
            500, "internal_error", "An internal error occurred", request_id
        )
    # The service decides ownership; the route only renders it. The 404/403
    # split is preserved deliberately -- see ExecutionService.load_owned_action.
    if result.outcome == "not_found":
        return None, request_id_error(404, "action_not_found", "Action not found", request_id)
    if result.outcome == "not_owned":
        return None, request_id_error(
            403, "agent_id_mismatch", "API key does not match the action's agent", request_id
        )
    return result.action, None


def _validate_create_linkage(  # pylint: disable=too-many-return-statements,too-many-arguments
    conn: sqlite3.Connection, action: Action, decision_id: str,
    approval_id: str | None, project_id: str | None, request_id: str,
) -> tuple[Any, str | None]:
    """Validate immutable cross-resource linkage before insert (R2/R4).

    Returns (error_response, None) on failure, or (None, resolved_project_id).
    Verifies referential coherence only — authorization disposition, approval
    status/expiry, and transition legality stay owned by ExecutionService.
    """
    decision = domain_store.load_decision(conn, decision_id)
    if decision is None:
        return request_id_error(404, "decision_not_found", "Decision not found", request_id), None
    if decision.action_id != action.action_id:
        return request_id_error(
            409, "decision_action_mismatch", "Decision does not belong to this action", request_id
        ), None

    if approval_id is not None:
        approval = domain_store.load_approval(conn, approval_id)
        if approval is None:
            return request_id_error(
                404, "approval_not_found", "Approval not found", request_id
            ), None
        if approval.decision_id != decision_id:
            return request_id_error(
                409, "approval_decision_mismatch",
                "Approval does not belong to this decision", request_id
            ), None

    # Authoritative project linkage (R4): derive from decision, else action.
    canonical_project = decision.project_id or action.project_id
    if canonical_project is not None:
        if project_id is not None and project_id != canonical_project:
            return request_id_error(
                409, "project_mismatch",
                "project_id conflicts with the canonical linkage", request_id
            ), None
        return None, canonical_project
    if project_id is None:
        return None, None
    # Caller-owned assignment (R4/R7): existence is the complete authorization
    # check in Phase-0 (no project ownership model); 403 project_access_denied
    # is reserved for a future ownership model.
    if domain_store.load_project(conn, project_id) is None:
        return request_id_error(404, "project_not_found", "Project not found", request_id), None
    return None, project_id


def _required_idempotency_key(request_id: str):
    key = request.headers.get(IDEMPOTENCY_KEY_HEADER, "").strip()
    if not key:
        return None, request_id_error(
            400, "idempotency_key_required", "Idempotency-Key is required", request_id,
        )
    if len(key) > 256 or not key.isascii() or not key.isprintable():
        return None, request_id_error(
            400, "invalid_idempotency_key", "Idempotency-Key is invalid", request_id,
        )
    return key, None


def _serialize(execution: Any, request_id: str) -> dict[str, Any]:
    """Canonical flat execution body + the HTTP envelope request_id.

    The envelope request_id (this HTTP request) intentionally occupies the
    top-level `request_id` key the transport reads; the execution's stored
    creation request_id is an internal field the SDK model does not surface.
    """
    body = execution.to_dict()
    body["request_id"] = request_id
    return body


def _serialize_lease(lease: ExecutionLease, request_id: str) -> dict[str, Any]:
    return {
        "execution_id": lease.execution_id,
        "lease_owner": lease.lease_owner,
        "fencing_token": lease.fencing_token,
        "lease_expires_at": format_utc(lease.lease_expires_at),
        "execution_deadline_at": format_utc(lease.execution_deadline_at),
        "request_id": request_id,
    }


def _lease_from_data(
    svc: ExecutionService, execution_id: str, data: dict[str, Any],
) -> ExecutionLease:
    value = data.get("lease")
    if not isinstance(value, dict) or set(value) != {"lease_owner", "fencing_token"}:
        raise _BadRequest(
            "lease must contain exactly lease_owner and fencing_token"
        )
    owner = value.get("lease_owner")
    token = value.get("fencing_token")
    if not isinstance(owner, str) or not owner:
        raise _BadRequest("lease_owner must be a non-empty string")
    if isinstance(token, bool) or not isinstance(token, int) or token < 1:
        raise _BadRequest("fencing_token must be a positive integer")
    return svc.resolve_execution_lease(
        execution_id, lease_owner=owner, fencing_token=token,
    )


def _map_service_error(exc: Exception, request_id: str):
    for exc_type, status, code, message in _SERVICE_ERROR_MAP:
        if isinstance(exc, exc_type):
            return request_id_error(status, code, message, request_id)
    return None


def _map_approval_error(exc: Exception, request_id: str):
    for exc_type, status, code, message in _APPROVAL_ERROR_MAP:
        if isinstance(exc, exc_type):
            return request_id_error(status, code, message, request_id)
    return None


# ---------------------------------------------------------------------------
# Per-verb transition handlers (validate request shape, then call the service)
# ---------------------------------------------------------------------------


def _do_authorize(ctx: _TransitionCtx):
    """PENDING -> AUTHORIZED, spending the approval when the Decision ESCALATEs.

    Still a thin adapter: the service owns the disposition rules, the approval
    validation ladder, the single-use consumption and the transaction. The route
    only supplies what only it knows — the active policy version, the
    authenticated principal, and an identifier for this authorization.

    The recorded identifier is deliberately NOT a ``cap_`` capability id: this
    API mints no bearer token, and naming one in the audit trail would claim
    authority that was never issued.
    """
    _check_allowed(ctx.data, ())
    return authorize_execution_atomically(
        ctx.svc.connection,
        execution_id=ctx.execution_id,
        active_policy_version=_active_policy_version(),
        capability_id=f"api_authorization_{uuid4()}",
        actor=ctx.principal_id,
        request_id=ctx.request_id,
    ).execution


def _do_start(ctx: _TransitionCtx):
    _check_allowed(ctx.data, ("lease",))
    return ctx.svc.start_execution(
        ctx.execution_id, request_id=ctx.request_id,
        lease=_lease_from_data(ctx.svc, ctx.execution_id, ctx.data),
    )


def _do_complete(ctx: _TransitionCtx):
    _check_allowed(ctx.data, (
        "succeeded", "result_summary", "result_reference", "observed_effects", "lease",
    ))
    _check_succeeded(ctx.data, expected=True)
    return ctx.svc.complete_execution(
        ctx.execution_id,
        result_summary=_opt_str(ctx.data, "result_summary"),
        result_reference=_opt_str(ctx.data, "result_reference"),
        observed_effects=_opt_obj(ctx.data, "observed_effects"),
        request_id=ctx.request_id,
        lease=_lease_from_data(ctx.svc, ctx.execution_id, ctx.data),
    )


def _do_fail(ctx: _TransitionCtx):
    _check_allowed(ctx.data, (
        "succeeded", "failure_code", "failure_summary", "observed_effects", "lease",
    ))
    _check_succeeded(ctx.data, expected=False)
    return ctx.svc.fail_execution(
        ctx.execution_id,
        failure_code=_req_str(ctx.data, "failure_code"),
        failure_summary=_opt_str(ctx.data, "failure_summary"),
        observed_effects=_opt_obj(ctx.data, "observed_effects"),
        request_id=ctx.request_id,
        lease=(
            _lease_from_data(ctx.svc, ctx.execution_id, ctx.data)
            if "lease" in ctx.data else None
        ),
    )


def _do_cancel(ctx: _TransitionCtx):
    _check_allowed(ctx.data, ("cancellation_reason",))
    reason = _opt_str(ctx.data, "cancellation_reason") or "cancellation_requested"
    return ctx.svc.cancel_execution(
        ctx.execution_id, reason=reason, request_id=ctx.request_id
    )


def _do_confirm_cancelled(ctx: _TransitionCtx):
    _check_allowed(ctx.data, ("cancellation_reason", "lease"))
    reason = _opt_str(ctx.data, "cancellation_reason") or "executor_confirmed"
    return ctx.svc.confirm_execution_cancelled(
        ctx.execution_id, reason=reason, confirmed_by_executor=True,
        request_id=ctx.request_id,
        lease=_lease_from_data(ctx.svc, ctx.execution_id, ctx.data),
    )


def _do_mark_timed_out(ctx: _TransitionCtx):
    _check_allowed(ctx.data, ("lease",))
    return ctx.svc.mark_execution_timed_out(
        ctx.execution_id, request_id=ctx.request_id,
        lease=_lease_from_data(ctx.svc, ctx.execution_id, ctx.data),
    )


def _do_mark_unknown(ctx: _TransitionCtx):
    _check_allowed(ctx.data, ("lease",))
    return ctx.svc.mark_execution_unknown(
        ctx.execution_id, request_id=ctx.request_id,
        lease=_lease_from_data(ctx.svc, ctx.execution_id, ctx.data),
    )


_Transition = Callable[[_TransitionCtx], Any]
_TRANSITIONS: dict[str, _Transition] = {
    "authorize": _do_authorize,
    "start": _do_start,
    "complete": _do_complete,
    "fail": _do_fail,
    "cancel": _do_cancel,
    "confirm_cancelled": _do_confirm_cancelled,
    "mark_timed_out": _do_mark_timed_out,
    "mark_unknown": _do_mark_unknown,
}

_ALWAYS_LEASED_TRANSITIONS = frozenset({
    "start", "complete", "confirm_cancelled", "mark_timed_out", "mark_unknown",
})


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@executions_blueprint.post("/actions/<action_id>/executions")
def create_execution_route(action_id: str):  # pylint: disable=too-many-return-statements,too-many-locals
    request_id, _header_present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return rid_error

    auth = check_agent_api_key()
    if auth.error is not None:
        return inject_request_id(auth.error, request_id)
    assert auth.principal is not None

    idempotency_key, key_error = _required_idempotency_key(request_id)
    if key_error is not None:
        return key_error
    assert idempotency_key is not None

    req = load_json_object_request(required_fields=_CREATE_REQUIRED_FIELDS)
    if req.error is not None:
        return inject_request_id(req.error, request_id)
    data = req.data
    assert data is not None

    # Strict top-level allowlist (also rejects server-owned + body request_id).
    if set(data) - _CREATE_ALLOWED_FIELDS:
        return request_id_error(400, "invalid_request", "Request contains unsupported fields",
                                request_id)
    try:
        executor_type = _req_str(data, "executor_type")
        executor_id = _req_str(data, "executor_id")
        decision_id = _req_str(data, "decision_id")
        approval_id = _opt_str(data, "approval_id")
        project_id = _opt_str(data, "project_id")
        metadata = _opt_obj(data, "metadata")
    except _BadRequest as exc:
        return request_id_error(400, "invalid_request", exc.message, request_id)

    svc, svc_err = _service(request_id)
    if svc_err is not None:
        return svc_err
    conn = svc.connection

    action, owner_err = _load_owned_action(conn, auth.principal.id, action_id, request_id)
    if owner_err is not None:
        return owner_err
    assert action is not None

    linkage_err, resolved_project = _validate_create_linkage(
        conn, action, decision_id, approval_id, project_id, request_id
    )
    if linkage_err is not None:
        return linkage_err

    try:
        result = svc.create_execution_checked(
            action_id=action_id, decision_id=decision_id,
            executor_type=executor_type, executor_id=executor_id,
            request_id=request_id, approval_id=approval_id,
            project_id=resolved_project, metadata=metadata,
            idempotency_key=idempotency_key, actor=auth.principal.id,
        )
    except ExecutionValidationError:
        return request_id_error(400, "invalid_request", "Request is not valid", request_id)
    except (IdempotencyConflictError, ExecutionAttemptConflictError) as exc:
        return _map_service_error(exc, request_id)
    except (DatabaseError, sqlite3.Error):
        _log.error("voscus.executions.create_persistence_error", extra={"request_id": request_id})
        return request_id_error(500, "internal_error", "An internal error occurred", request_id)

    response = jsonify(_serialize(result.execution, request_id))
    response.status_code = 200 if result.replayed else 201
    response.headers["Location"] = f"/executions/{result.execution.execution_id}"
    return response


@executions_blueprint.patch("/executions/<execution_id>")
def transition_execution_route(execution_id: str):
    # pylint: disable=too-many-return-statements,too-many-locals,too-many-branches
    request_id, _header_present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return rid_error

    auth = check_agent_api_key()
    if auth.error is not None:
        return inject_request_id(auth.error, request_id)
    assert auth.principal is not None

    req = load_json_object_request(required_fields=("transition",))
    if req.error is not None:
        return inject_request_id(req.error, request_id)
    data = req.data
    assert data is not None

    transition = data.get("transition")
    if not isinstance(transition, str) or transition not in _TRANSITIONS:
        return request_id_error(400, "invalid_request", "Unknown or missing transition", request_id)

    svc, svc_err = _service(request_id)
    if svc_err is not None:
        return svc_err
    conn = svc.connection

    try:
        execution = svc.get_execution(execution_id)
    except (DatabaseError, sqlite3.Error):
        return request_id_error(500, "internal_error", "An internal error occurred", request_id)
    if execution is None:
        return request_id_error(404, "execution_not_found", "Execution not found", request_id)

    _action, owner_err = _load_owned_action(
        conn, auth.principal.id, execution.action_id, request_id
    )
    if owner_err is not None:
        return owner_err

    if (transition in _ALWAYS_LEASED_TRANSITIONS
            or (transition == "fail" and execution.status.value == "executing")):
        if "lease" not in data:
            return request_id_error(
                400, "execution_lease_required",
                "A server-issued execution lease is required", request_id,
            )

    try:
        updated = _TRANSITIONS[transition](
            _TransitionCtx(
                svc=svc, execution_id=execution_id, data=data,
                request_id=request_id, principal_id=auth.principal.id,
            )
        )
    except _BadRequest as exc:
        return request_id_error(400, "invalid_request", exc.message, request_id)
    except _PolicyUnavailable:
        return request_id_error(
            503, "policy_not_loaded",
            "No active policy is available to authorize against", request_id,
        )
    except ExecutionValidationError:
        return request_id_error(400, "invalid_request", "Request is not valid", request_id)
    except ApprovalAuthorizationError as exc:
        mapped = _map_approval_error(exc, request_id)
        if mapped is not None:
            return mapped
        _log.error(
            "voscus.executions.unmapped_approval_error",
            extra={"request_id": request_id, "exception_type": type(exc).__name__},
        )
        return request_id_error(500, "internal_error", "An internal error occurred", request_id)
    except (ExecutionServiceError, ExecutionTransitionError) as exc:
        mapped = _map_service_error(exc, request_id)
        if mapped is not None:
            return mapped
        _log.error(
            "voscus.executions.unmapped_service_error",
            extra={"request_id": request_id, "exception_type": type(exc).__name__},
        )
        return request_id_error(500, "internal_error", "An internal error occurred", request_id)
    except (DatabaseError, sqlite3.Error):
        _log.error("voscus.executions.transition_persistence_error",
                   extra={"request_id": request_id})
        return request_id_error(500, "internal_error", "An internal error occurred", request_id)

    return jsonify(_serialize(updated, request_id)), 200


@executions_blueprint.post("/executions/<execution_id>/lease")
def claim_execution_lease_route(execution_id: str):  # pylint: disable=too-many-locals,too-many-return-statements
    """Claim authorized work after enforcing agent/action ownership."""
    request_id, _header_present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return rid_error
    auth = check_agent_api_key()
    if auth.error is not None:
        return inject_request_id(auth.error, request_id)
    assert auth.principal is not None

    req = load_json_object_request(required_fields=("lease_owner",))
    if req.error is not None:
        return inject_request_id(req.error, request_id)
    data = req.data
    assert data is not None
    if set(data) != {"lease_owner"}:
        return request_id_error(
            400, "invalid_request", "Request contains unsupported fields", request_id,
        )
    try:
        lease_owner = _req_str(data, "lease_owner")
    except _BadRequest as exc:
        return request_id_error(400, "invalid_request", exc.message, request_id)
    if len(lease_owner) > 128 or not lease_owner.isascii() or not lease_owner.isprintable():
        return request_id_error(
            400, "invalid_request", "lease_owner must be printable ASCII at most 128 chars",
            request_id,
        )

    svc, svc_err = _service(request_id)
    if svc_err is not None:
        return svc_err
    try:
        execution = svc.get_execution(execution_id)
        _action, owner_err = _load_owned_action(
            svc.connection, auth.principal.id, execution.action_id, request_id,
        )
        if owner_err is not None:
            return owner_err
        lease = svc.claim_execution(execution_id, lease_owner=lease_owner)
    except (ExecutionServiceError, ExecutionTransitionError) as exc:
        mapped = _map_service_error(exc, request_id)
        return mapped or request_id_error(
            500, "internal_error", "An internal error occurred", request_id,
        )
    except (DatabaseError, sqlite3.Error):
        return request_id_error(500, "internal_error", "An internal error occurred", request_id)
    return jsonify(_serialize_lease(lease, request_id)), 200


@executions_blueprint.post("/executions/<execution_id>/lease/heartbeat")
def heartbeat_execution_lease_route(execution_id: str):  # pylint: disable=too-many-locals,too-many-return-statements
    """Renew the authenticated worker's current fenced lease."""
    request_id, _header_present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return rid_error
    auth = check_agent_api_key()
    if auth.error is not None:
        return inject_request_id(auth.error, request_id)
    assert auth.principal is not None

    req = load_json_object_request(required_fields=("lease",))
    if req.error is not None:
        return inject_request_id(req.error, request_id)
    data = req.data
    assert data is not None
    if set(data) != {"lease"}:
        return request_id_error(
            400, "invalid_request", "Request contains unsupported fields", request_id,
        )
    svc, svc_err = _service(request_id)
    if svc_err is not None:
        return svc_err
    try:
        execution = svc.get_execution(execution_id)
        _action, owner_err = _load_owned_action(
            svc.connection, auth.principal.id, execution.action_id, request_id,
        )
        if owner_err is not None:
            return owner_err
        lease = _lease_from_data(svc, execution_id, data)
        renewed = svc.heartbeat_execution(lease)
    except _BadRequest as exc:
        return request_id_error(400, "invalid_request", exc.message, request_id)
    except (ExecutionServiceError, ExecutionTransitionError) as exc:
        mapped = _map_service_error(exc, request_id)
        return mapped or request_id_error(
            500, "internal_error", "An internal error occurred", request_id,
        )
    except (DatabaseError, sqlite3.Error):
        return request_id_error(500, "internal_error", "An internal error occurred", request_id)
    return jsonify(_serialize_lease(renewed, request_id)), 200


@executions_blueprint.post("/executions/<execution_id>/retry")
def retry_execution_route(execution_id: str):
    # pylint: disable=too-many-return-statements,too-many-locals,too-many-branches
    """Create a new pending attempt through the authoritative state machine."""
    request_id, _header_present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return rid_error
    auth = check_agent_api_key()
    if auth.error is not None:
        return inject_request_id(auth.error, request_id)
    assert auth.principal is not None

    idempotency_key, key_error = _required_idempotency_key(request_id)
    if key_error is not None:
        return key_error
    assert idempotency_key is not None

    req = load_json_object_request(required_fields=())
    if req.error is not None:
        return inject_request_id(req.error, request_id)
    data = req.data
    assert data is not None
    if set(data) - {"metadata"}:
        return request_id_error(
            400, "invalid_request", "Request contains unsupported fields", request_id,
        )
    try:
        metadata = _opt_obj(data, "metadata")
    except _BadRequest as exc:
        return request_id_error(400, "invalid_request", exc.message, request_id)
    svc, svc_err = _service(request_id)
    if svc_err is not None:
        return svc_err
    try:
        previous = svc.get_execution(execution_id)
    except (DatabaseError, sqlite3.Error):
        return request_id_error(500, "internal_error", "An internal error occurred", request_id)
    if previous is None:
        return request_id_error(404, "execution_not_found", "Execution not found", request_id)
    _action, owner_err = _load_owned_action(
        svc.connection, auth.principal.id, previous.action_id, request_id,
    )
    if owner_err is not None:
        return owner_err

    try:
        # An ESCALATE retry may only reuse an Approval that is still fully
        # authorizable AND UNSPENT, so the policy binding has to be checked —
        # but ONLY then. An ALLOW/WARN retry binds no Approval and
        # create_retry ignores the version for it, so resolving the provider
        # first would turn a policy outage into an outage for ordinary retries.
        retry = svc.create_retry(
            execution_id, request_id=request_id, idempotency_key=idempotency_key,
            metadata=metadata, actor=auth.principal.id,
            active_policy_version=(
                _active_policy_version()
                if _retry_binds_an_approval(svc.connection, previous) else None
            ),
        )
    except _PolicyUnavailable:
        return request_id_error(
            503, "policy_not_loaded",
            "No active policy is available to authorize against", request_id,
        )
    except ExecutionValidationError:
        return request_id_error(400, "invalid_request", "Request is not valid", request_id)
    except (ExecutionServiceError, ExecutionTransitionError) as exc:
        mapped = _map_service_error(exc, request_id)
        if mapped is not None:
            return mapped
        return request_id_error(500, "internal_error", "An internal error occurred", request_id)
    except (DatabaseError, sqlite3.Error):
        return request_id_error(500, "internal_error", "An internal error occurred", request_id)

    response = jsonify(_serialize(retry, request_id))
    response.status_code = 201
    response.headers["Location"] = f"/executions/{retry.execution_id}"
    return response


@executions_blueprint.get("/executions/<execution_id>")
def get_execution_route(execution_id: str):  # pylint: disable=too-many-return-statements
    request_id, _header_present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return rid_error

    auth = check_agent_api_key()
    if auth.error is not None:
        return inject_request_id(auth.error, request_id)
    assert auth.principal is not None

    svc, svc_err = _service(request_id)
    if svc_err is not None:
        return svc_err
    conn = svc.connection

    try:
        execution = svc.get_execution(execution_id)
    except (DatabaseError, sqlite3.Error):
        return request_id_error(500, "internal_error", "An internal error occurred", request_id)
    if execution is None:
        return request_id_error(404, "execution_not_found", "Execution not found", request_id)

    _action, owner_err = _load_owned_action(
        conn, auth.principal.id, execution.action_id, request_id
    )
    if owner_err is not None:
        return owner_err

    return jsonify(_serialize(execution, request_id)), 200
