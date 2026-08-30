"""Authenticated persistent Session and Run lifecycle HTTP routes."""

from __future__ import annotations

import sqlite3
from datetime import datetime
from typing import Any

from flask import Blueprint, current_app, jsonify, request

from voscus.db.lifecycle_service import (
    LifecycleConflictError,
    LifecycleNotFoundError,
    LifecycleTransitionError,
    ProjectArchivedError,
    SessionHasRunningRunsError,
    SessionRunLifecycleService,
)
from voscus.db.operation_ledger import ReservedScopeError, normalize_project_scope
from voscus.domain_model.common import DomainModelError, LifecycleError, format_utc
from voscus.domain_model.provenance import (
    ProvenanceValidationError,
    validate_provenance_metadata,
)
from voscus.domain_model.enums import RunStatus, SessionStatus
from voscus.payload_safety import assess_payload_safety
from voscus.routes.support import (
    check_agent_api_key,
    inject_request_id,
    load_json_object_request,
    read_project_key,
    request_id_error,
    resolve_header_request_id,
)

lifecycle_blueprint = Blueprint("lifecycle", __name__)


class _BadRequest(ValueError):
    pass


def _context():
    request_id, _present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return None, None, None, rid_error
    auth = check_agent_api_key()
    if auth.error is not None:
        return None, None, None, inject_request_id(auth.error, request_id)
    assert auth.principal is not None
    supplied_scope, header_error = read_project_key(request_id)
    if header_error is not None:
        return None, None, None, header_error
    try:
        normalize_project_scope(supplied_scope)
    except ReservedScopeError:
        return None, None, None, request_id_error(
            400, "invalid_project_scope", "Project scope is invalid", request_id,
        )
    service = current_app.config.get("VOSCUS_LIFECYCLE_SERVICE")
    if not isinstance(service, SessionRunLifecycleService):
        return None, None, None, request_id_error(
            503, "lifecycle_unavailable", "Lifecycle service is unavailable", request_id,
        )
    return request_id, auth.principal.id, supplied_scope, None


def _operation_key(request_id: str):
    key = request.headers.get("Idempotency-Key", "").strip()
    if not key:
        return None, request_id_error(
            400, "idempotency_key_required", "Idempotency-Key is required", request_id,
        )
    if len(key) > 256 or not key.isascii() or not key.isprintable():
        return None, request_id_error(
            400, "invalid_idempotency_key", "Idempotency-Key is invalid", request_id,
        )
    return key, None


def _load(request_id: str, *, required: tuple[str, ...], allowed: set[str]):
    loaded = load_json_object_request(required_fields=required)
    if loaded.error is not None:
        return None, inject_request_id(loaded.error, request_id)
    data = loaded.data
    assert data is not None
    if set(data) - allowed:
        return None, request_id_error(
            400, "invalid_request", "Request contains unsupported fields", request_id,
        )
    verdict = assess_payload_safety(data)
    if not verdict.safe:
        return None, request_id_error(
            400, verdict.code or "unsafe_payload",
            verdict.message or "Request payload is unsafe", request_id,
        )
    return data, None


def _required_string(data: dict[str, Any], field: str) -> str:
    value = data.get(field)
    if not isinstance(value, str) or not value.strip():
        raise _BadRequest(f"{field} must be a non-empty string")
    if len(value) > 4096:
        raise _BadRequest(f"{field} must not exceed 4096 characters")
    return value


def _metadata(data: dict[str, Any]) -> dict[str, Any]:
    value = data.get("metadata", {})
    if not isinstance(value, dict):
        raise _BadRequest("metadata must be a JSON object")
    return dict(value)


def _session_body(
    session, summary: str | None, request_id: str, *,
    last_activity_at: datetime | None = None,
) -> dict[str, Any]:
    return {
        "session_id": session.session_id,
        "agent_name": session.actor.agent_name or session.actor.actor_id,
        "status": session.status.value,
        "started_at": format_utc(session.started_at),
        "completed_at": format_utc(session.ended_at),
        # Derived from committed Voscus records, never reported by the caller:
        # see voscus.db.last_activity for what counts and what deliberately
        # does not. Null only when the entity has no activity at all.
        "last_activity_at": format_utc(last_activity_at),
        "failure_code": session.failure_code,
        "failure_summary": session.failure_summary,
        "summary": summary,
        "metadata": dict(session.metadata),
        "request_id": request_id,
    }


def _run_duration_seconds(run) -> float | None:
    """Elapsed wall-clock seconds, DERIVED rather than stored.

    ``None`` whenever either endpoint is missing -- a running Run has no end, and
    a historical PENDING row has no start.

    ``total_seconds()``, deliberately, never ``timedelta.seconds``: the latter is
    the seconds component *within* a day, so a 25-hour Run would report 3600.
    No rounding either; the caller can round, but the server cannot un-round.
    """
    if run.started_at is None or run.completed_at is None:
        return None
    return (run.completed_at - run.started_at).total_seconds()


def _run_body(
    run, objective: str, summary: str | None, request_id: str, *,
    last_activity_at: datetime | None = None,
) -> dict[str, Any]:
    return {
        "run_id": run.run_id, "session_id": run.session_id,
        "objective": objective, "status": run.status.value,
        "started_at": format_utc(run.started_at),
        "completed_at": format_utc(run.completed_at),
        "last_activity_at": format_utc(last_activity_at),
        "duration_seconds": _run_duration_seconds(run),
        "summary": summary,
        # Explicit failure evidence. Both are stored on the row and both were
        # invisible over HTTP, so an operator reading a FAILED Run could see the
        # reason only through `summary`. `failure_code` names the SOURCE of the
        # report ("reported_failed" = an agent reported it), never a causal
        # category; `Run.__post_init__` keeps both null for every non-FAILED
        # status, which is why CANCELLED carries its reason in `summary` alone.
        "failure_code": run.failure_code,
        "failure_summary": run.failure_summary,
        "metadata": dict(run.metadata), "request_id": request_id,
    }


def _error(exc: Exception, request_id: str):  # pylint: disable=too-many-return-statements
    if isinstance(exc, LifecycleNotFoundError):
        return request_id_error(404, "lifecycle_not_found", "Resource not found", request_id)
    if isinstance(exc, LifecycleConflictError):
        return request_id_error(
            409, "idempotency_conflict", "Idempotency key conflicts with prior intent",
            request_id,
        )
    # Both subclass LifecycleTransitionError, so they must be matched FIRST or
    # the generic branch below would answer for them and erase the distinction
    # between "this Project is closed", "finish your runs" and "that transition
    # is illegal" -- three different fixes for the caller.
    if isinstance(exc, (ProjectArchivedError, SessionHasRunningRunsError)):
        return request_id_error(409, exc.code, str(exc), request_id)
    if isinstance(exc, LifecycleTransitionError):
        return request_id_error(
            409, "invalid_lifecycle_transition", "Lifecycle transition is not allowed",
            request_id,
        )
    if isinstance(exc, _BadRequest):
        return request_id_error(400, "invalid_request", str(exc), request_id)
    # A missing terminal-outcome reason is a malformed request, not a lifecycle
    # conflict, so it keeps the 400 the generic DomainModelError branch would
    # give it -- but with the specific message, because "supply a summary" is
    # actionable and names no resource the caller cannot already see.
    # Both carry an actionable message that names no resource the caller cannot
    # already see -- "supply a summary", "that reserved key is not recognised" --
    # so they keep it instead of the generic DomainModelError text below.
    if isinstance(exc, (LifecycleError, ProvenanceValidationError)):
        return request_id_error(400, "invalid_request", str(exc), request_id)
    if isinstance(exc, (DomainModelError, ValueError)):
        return request_id_error(
            400, "invalid_request", "Request fields failed validation", request_id,
        )
    return request_id_error(
        503, "lifecycle_persistence_unavailable",
        "Lifecycle persistence is temporarily unavailable", request_id,
    )


@lifecycle_blueprint.post("/sessions")
def start_session():
    request_id, agent_id, scope, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and agent_id is not None
    key, key_error = _operation_key(request_id)
    if key_error is not None:
        return key_error
    data, data_error = _load(
        request_id, required=("agent_name",), allowed={"agent_name", "metadata"},
    )
    if data_error is not None:
        return data_error
    assert data is not None and key is not None
    try:
        service = current_app.config["VOSCUS_LIFECYCLE_SERVICE"]
        session, created = service.start_session(
            agent_id=agent_id, project_scope=scope,
            agent_name=_required_string(data, "agent_name"), metadata=_metadata(data),
            operation_key=key,
        )
    except (LifecycleConflictError, LifecycleNotFoundError, LifecycleTransitionError,
            DomainModelError, _BadRequest, ValueError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    response = jsonify(_session_body(
        session, None, request_id,
        last_activity_at=service.last_activity_for_session(session.session_id),
    ))
    response.status_code = 201 if created else 200
    response.headers["Location"] = f"/sessions/{session.session_id}"
    return response


@lifecycle_blueprint.get("/sessions/<session_id>")
def get_session(session_id: str):
    request_id, agent_id, scope, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and agent_id is not None
    service = current_app.config["VOSCUS_LIFECYCLE_SERVICE"]
    try:
        session, summary = service.get_session_for_agent(
            session_id, agent_id=agent_id, project_scope=scope,
        )
    except (LifecycleNotFoundError, DomainModelError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    return jsonify(_session_body(
        session, summary, request_id,
        last_activity_at=service.last_activity_for_session(session.session_id),
    )), 200


@lifecycle_blueprint.patch("/sessions/<session_id>")
def complete_session(session_id: str):
    request_id, agent_id, scope, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and agent_id is not None
    key, key_error = _operation_key(request_id)
    if key_error is not None:
        return key_error
    data, data_error = _load(
        request_id, required=("status",), allowed={"status", "summary"},
    )
    if data_error is not None:
        return data_error
    assert data is not None and key is not None
    service = current_app.config["VOSCUS_LIFECYCLE_SERVICE"]
    try:
        status = SessionStatus(_required_string(data, "status"))
        summary = data.get("summary")
        if summary is not None and not isinstance(summary, str):
            raise _BadRequest("summary must be a string or null")
        if isinstance(summary, str) and len(summary) > 4096:
            raise _BadRequest("summary must not exceed 4096 characters")
        session, stored_summary = service.complete_session(
            session_id, agent_id=agent_id, project_scope=scope,
            status=status, summary=summary, operation_key=key,
        )
    except (LifecycleConflictError, LifecycleNotFoundError, LifecycleTransitionError,
            DomainModelError, _BadRequest, ValueError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    return jsonify(_session_body(
        session, stored_summary, request_id,
        last_activity_at=service.last_activity_for_session(session.session_id),
    )), 200


@lifecycle_blueprint.post("/sessions/<session_id>/runs")
def start_run(session_id: str):  # pylint: disable=too-many-locals
    request_id, agent_id, scope, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and agent_id is not None
    key, key_error = _operation_key(request_id)
    if key_error is not None:
        return key_error
    data, data_error = _load(
        request_id, required=("objective",), allowed={"objective", "metadata"},
    )
    if data_error is not None:
        return data_error
    assert data is not None and key is not None
    try:
        service = current_app.config["VOSCUS_LIFECYCLE_SERVICE"]
        metadata = _metadata(data)
        # Checked here for a fast, specific 400. The service checks it again --
        # this is a convenience, not the enforcement point, because a direct
        # service caller never passes through this route.
        validate_provenance_metadata(metadata)
        run, created = service.start_run(
            session_id, agent_id=agent_id, project_scope=scope,
            objective=_required_string(data, "objective"), metadata=metadata,
            operation_key=key,
        )
        run, objective, summary = service.get_run_for_agent(
            run.run_id, agent_id=agent_id, project_scope=scope,
        )
    except (LifecycleConflictError, LifecycleNotFoundError, LifecycleTransitionError,
            DomainModelError, _BadRequest, ValueError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    response = jsonify(_run_body(
        run, objective, summary, request_id,
        last_activity_at=service.last_activity_for_run(run.run_id),
    ))
    response.status_code = 201 if created else 200
    response.headers["Location"] = f"/runs/{run.run_id}"
    return response


@lifecycle_blueprint.get("/runs/<run_id>")
def get_run(run_id: str):
    request_id, agent_id, scope, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and agent_id is not None
    service = current_app.config["VOSCUS_LIFECYCLE_SERVICE"]
    try:
        run, objective, summary = service.get_run_for_agent(
            run_id, agent_id=agent_id, project_scope=scope,
        )
    except (LifecycleNotFoundError, DomainModelError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    return jsonify(_run_body(
        run, objective, summary, request_id,
        last_activity_at=service.last_activity_for_run(run.run_id),
    )), 200


@lifecycle_blueprint.patch("/runs/<run_id>")
def complete_run(run_id: str):  # pylint: disable=too-many-locals
    request_id, agent_id, scope, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and agent_id is not None
    key, key_error = _operation_key(request_id)
    if key_error is not None:
        return key_error
    data, data_error = _load(
        request_id, required=("status",), allowed={"status", "summary"},
    )
    if data_error is not None:
        return data_error
    assert data is not None and key is not None
    service = current_app.config["VOSCUS_LIFECYCLE_SERVICE"]
    try:
        status = RunStatus(_required_string(data, "status"))
        summary = data.get("summary")
        if summary is not None and not isinstance(summary, str):
            raise _BadRequest("summary must be a string or null")
        if isinstance(summary, str) and len(summary) > 4096:
            raise _BadRequest("summary must not exceed 4096 characters")
        run, objective, stored_summary = service.complete_run(
            run_id, agent_id=agent_id, project_scope=scope, status=status,
            summary=summary, operation_key=key,
        )
    except (LifecycleConflictError, LifecycleNotFoundError, LifecycleTransitionError,
            DomainModelError, _BadRequest, ValueError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    return jsonify(_run_body(
        run, objective, stored_summary, request_id,
        last_activity_at=service.last_activity_for_run(run.run_id),
    )), 200
