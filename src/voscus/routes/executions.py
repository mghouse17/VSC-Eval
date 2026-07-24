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

Request IDs are header-only (``X-Request-ID``); a body ``request_id`` is rejected
as an unknown field. Transition-time ``metadata`` is not supported (metadata is
create-only); ``mark_timed_out``/``mark_unknown`` accept no result/evidence fields.
"""

from __future__ import annotations

import logging
import sqlite3
from typing import Any, Callable

from flask import Blueprint, current_app, jsonify, request
from werkzeug.exceptions import RequestEntityTooLarge

from voscus.db import domain_store
from voscus.db.errors import (
    ApprovalExpiredError,
    ApprovalRequiredError,
    ExecutionNotAuthorizedError,
    ExecutionNotFoundError,
    ExecutionServiceError,
    ExecutionStaleStateError,
    ExecutionTransitionError,
    IdempotencyConflictError,
    ReauthorizationRequiredError,
)
from voscus.db.execution_service import ExecutionService
from voscus.db.store import DatabaseError
from voscus.domain_model.action import Action
from voscus.domain_model.enums import ExecutionStatus
from voscus.domain_model.execution import ExecutionValidationError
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
    (ExecutionStaleStateError, 409, "stale_execution_state",
     "The execution state changed before the transition was applied."),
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


@executions_blueprint.errorhandler(RequestEntityTooLarge)
def _handle_request_entity_too_large(_: RequestEntityTooLarge):
    return error_response(413, "payload_too_large", "Request payload is too large")


class _BadRequest(Exception):
    """A route-level request-shape violation. Carries a client-safe message that
    never echoes an attacker-controlled value."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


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


def _req_bool(data: dict[str, Any], key: str) -> bool:
    value = data.get(key)
    if not isinstance(value, bool):
        raise _BadRequest(f"{key} must be a boolean")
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
        action = domain_store.load_canonical_action(conn, action_id)
    except (DatabaseError, sqlite3.Error):
        _log.error(
            "voscus.executions.action_load_failed",
            extra={"request_id": request_id, "action_id": action_id},
        )
        return None, request_id_error(
            500, "internal_error", "An internal error occurred", request_id
        )
    if action is None:
        return None, request_id_error(404, "action_not_found", "Action not found", request_id)
    if action.actor.actor_id != principal_id:
        return None, request_id_error(
            403, "agent_id_mismatch", "API key does not match the action's agent", request_id
        )
    return action, None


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


def _idempotency_key() -> str | None:
    key = request.headers.get(IDEMPOTENCY_KEY_HEADER)
    return key.strip() if key and key.strip() else None


def _serialize(execution: Any, request_id: str) -> dict[str, Any]:
    """Canonical flat execution body + the HTTP envelope request_id.

    The envelope request_id (this HTTP request) intentionally occupies the
    top-level `request_id` key the transport reads; the execution's stored
    creation request_id is an internal field the SDK model does not surface.
    """
    body = execution.to_dict()
    body["request_id"] = request_id
    return body


def _map_service_error(exc: Exception, request_id: str):
    for exc_type, status, code, message in _SERVICE_ERROR_MAP:
        if isinstance(exc, exc_type):
            return request_id_error(status, code, message, request_id)
    return None


# ---------------------------------------------------------------------------
# Per-verb transition handlers (validate request shape, then call the service)
# ---------------------------------------------------------------------------


def _do_authorize(svc: ExecutionService, eid: str, data: dict[str, Any], rid: str):
    _check_allowed(data, ())
    return svc.authorize_execution(eid, request_id=rid)


def _do_start(svc: ExecutionService, eid: str, data: dict[str, Any], rid: str):
    _check_allowed(data, ())
    return svc.start_execution(eid, request_id=rid)


def _do_complete(svc: ExecutionService, eid: str, data: dict[str, Any], rid: str):
    _check_allowed(data, ("succeeded", "result_summary", "result_reference", "observed_effects"))
    _check_succeeded(data, expected=True)
    return svc.complete_execution(
        eid,
        result_summary=_opt_str(data, "result_summary"),
        result_reference=_opt_str(data, "result_reference"),
        observed_effects=_opt_obj(data, "observed_effects"),
        request_id=rid,
    )


def _do_fail(svc: ExecutionService, eid: str, data: dict[str, Any], rid: str):
    _check_allowed(data, ("succeeded", "failure_code", "failure_summary", "observed_effects"))
    _check_succeeded(data, expected=False)
    return svc.fail_execution(
        eid,
        failure_code=_req_str(data, "failure_code"),
        failure_summary=_opt_str(data, "failure_summary"),
        observed_effects=_opt_obj(data, "observed_effects"),
        request_id=rid,
    )


def _do_cancel(svc: ExecutionService, eid: str, data: dict[str, Any], rid: str):
    _check_allowed(data, ("cancellation_reason",))
    reason = _opt_str(data, "cancellation_reason") or "cancellation_requested"
    return svc.cancel_execution(eid, reason=reason, request_id=rid)


def _do_confirm_cancelled(svc: ExecutionService, eid: str, data: dict[str, Any], rid: str):
    _check_allowed(data, ("cancellation_reason",))
    reason = _opt_str(data, "cancellation_reason") or "executor_confirmed"
    return svc.confirm_execution_cancelled(
        eid, reason=reason, confirmed_by_executor=True, request_id=rid
    )


def _do_mark_timed_out(svc: ExecutionService, eid: str, data: dict[str, Any], rid: str):
    _check_allowed(data, ())
    return svc.mark_execution_timed_out(eid, request_id=rid)


def _do_mark_unknown(svc: ExecutionService, eid: str, data: dict[str, Any], rid: str):
    _check_allowed(data, ())
    return svc.mark_execution_unknown(eid, request_id=rid)


def _do_reconcile(svc: ExecutionService, eid: str, data: dict[str, Any], rid: str):
    _check_allowed(
        data,
        ("succeeded", "result_summary", "result_reference", "failure_code",
         "failure_summary", "observed_effects"),
    )
    succeeded = _req_bool(data, "succeeded")
    observed = ExecutionStatus.SUCCEEDED if succeeded else ExecutionStatus.FAILED
    return svc.reconcile_execution(
        eid,
        observed_outcome=observed,
        result_summary=_opt_str(data, "result_summary"),
        result_reference=_opt_str(data, "result_reference"),
        failure_code=_opt_str(data, "failure_code"),
        failure_summary=_opt_str(data, "failure_summary"),
        evidence=_opt_obj(data, "observed_effects"),
        request_id=rid,
    )


_Transition = Callable[[ExecutionService, str, dict[str, Any], str], Any]
_TRANSITIONS: dict[str, _Transition] = {
    "authorize": _do_authorize,
    "start": _do_start,
    "complete": _do_complete,
    "fail": _do_fail,
    "cancel": _do_cancel,
    "confirm_cancelled": _do_confirm_cancelled,
    "mark_timed_out": _do_mark_timed_out,
    "mark_unknown": _do_mark_unknown,
    "reconcile": _do_reconcile,
}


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
            idempotency_key=_idempotency_key(), actor=auth.principal.id,
        )
    except ExecutionValidationError:
        return request_id_error(400, "invalid_request", "Request is not valid", request_id)
    except IdempotencyConflictError as exc:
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

    try:
        updated = _TRANSITIONS[transition](svc, execution_id, data, request_id)
    except _BadRequest as exc:
        return request_id_error(400, "invalid_request", exc.message, request_id)
    except ExecutionValidationError:
        return request_id_error(400, "invalid_request", "Request is not valid", request_id)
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
