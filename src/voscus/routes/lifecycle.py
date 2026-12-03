"""Authenticated persistent Session and Run lifecycle HTTP routes."""

from __future__ import annotations

import sqlite3
from datetime import datetime
from typing import Any

from flask import Blueprint, current_app, jsonify, request
from werkzeug.exceptions import BadRequest

from voscus.db.lifecycle_service import (
    LifecycleConflictError,
    LifecycleNotFoundError,
    LifecycleTransitionError,
    ProjectArchivedError,
    SessionHasOpenExecutionsError,
    SessionHasRunningRunsError,
    SessionRunLifecycleService,
)
from voscus.db.cursor import (
    Cursor,
    CursorSigningUnavailableError,
    InvalidCursorError,
    decode_cursor,
    encode_cursor,
    resolve_signing_key,
)
from voscus.db.listing import (
    ActionQuery,
    QueryValidationError,
    RunQuery,
    SessionQuery,
)
from voscus.db.operation_ledger import ReservedScopeError, normalize_project_scope
from voscus.domain_model.common import (
    DomainModelError,
    LifecycleError,
    format_utc,
    parse_timestamp,
)
from voscus.domain_model.provenance import (
    ProvenanceValidationError,
    validate_provenance_metadata,
)
from voscus.domain_model.enums import (
    RunStatus,
    SessionStatus,
    TERMINAL_SESSION_STATUSES,
)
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

# Stored values rather than enum members: `final_outcome` is decided against the
# raw `status` column, which a legacy row may carry without it ever having been
# through the domain enum on the way out.
_TERMINAL_SESSION_STATUS_VALUES: frozenset[str] = frozenset(
    status.value for status in TERMINAL_SESSION_STATUSES
)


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


def _optional_json_object(request_id: str, *, allowed: set[str]):
    """Load a request body that may legitimately be absent. Returns (data, error).

    ``_load`` cannot express this: it goes through ``load_json_object_request``,
    which calls ``get_json(force=False, silent=False)`` and therefore raises on
    an empty body and on a missing JSON content type. A bodyless POST is a
    reasonable way to say "complete this, no summary", so it gets a loader that
    says so rather than a 400 that blames the caller for sending nothing.

    ``silent=True`` is deliberately NOT used: it returns ``None`` for malformed
    JSON *and* for a valid ``null``, which collapses two different mistakes into
    one code. So emptiness is decided on the raw bytes, and anything non-empty is
    parsed loudly.

    ============================================  ==========================
    empty body, any or absent Content-Type        ``{}``
    a JSON object                                 the object
    malformed JSON                                400 ``invalid_json``
    valid JSON ``null``, array or scalar          400 ``invalid_request``
    a key outside ``allowed``                     400 ``invalid_request``
    credential-like payload                       the payload verdict's code
    ============================================  ==========================

    ``force=True`` means a well-formed object with no ``Content-Type`` is
    accepted rather than becoming Werkzeug's 415 HTML. Nothing is trusted on
    that account: the allowlist and the payload-safety gate below still apply,
    in the same order ``_load`` applies them.
    """
    if not request.get_data():
        return {}, None
    try:
        data = request.get_json(force=True, silent=False)
    except BadRequest:
        return None, request_id_error(
            400, "invalid_json", "Request body must be valid JSON", request_id,
        )
    if not isinstance(data, dict):
        return None, request_id_error(
            400, "invalid_request", "Request body must be a JSON object", request_id,
        )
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


def _summary_field(data: dict[str, Any]) -> str | None:
    """The optional ``summary``, validated exactly as PATCH validates it."""
    summary = data.get("summary")
    if summary is not None and not isinstance(summary, str):
        raise _BadRequest("summary must be a string or null")
    if isinstance(summary, str) and len(summary) > 4096:
        raise _BadRequest("summary must not exceed 4096 characters")
    return summary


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
    if isinstance(exc, (ProjectArchivedError, SessionHasRunningRunsError,
                        SessionHasOpenExecutionsError)):
        return request_id_error(409, exc.code, str(exc), request_id)
    # A malformed filter, named. It reaches here from the service rather than
    # from query parsing -- `agent_id` is well-formed but names someone else --
    # so it needs the specific message, not the generic ValueError text below.
    if isinstance(exc, QueryValidationError):
        return request_id_error(400, "invalid_request", str(exc), request_id)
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


def _terminal_session_response(request_id: str, session, stored_summary):
    """The shared 200 body for every terminal Session transition."""
    service = current_app.config["VOSCUS_LIFECYCLE_SERVICE"]
    return jsonify(_session_body(
        session, stored_summary, request_id,
        last_activity_at=service.last_activity_for_session(session.session_id),
    )), 200


@lifecycle_blueprint.post("/sessions/<session_id>/complete")
def complete_session_explicitly(session_id: str):
    """Complete a Session. The intent is in the path, not the body.

    ``PATCH /sessions/{id}`` still does this and keeps working; what it cannot do
    is stop a caller from typing the wrong terminal status into a body. Here the
    status is structural.

    **Replays across routes.** This delegates to the same service method PATCH
    calls, and the completion fingerprint is ``(session_id, status, summary)``
    with no notion of which route asked -- so the same ``Idempotency-Key`` with
    the same effective intent replays, whichever route sent it first. That is
    why this handler contains no write logic of its own.

    The body is optional: bodyless, ``{}`` and ``{"summary": ...}`` all mean the
    same thing. A ``status`` key is **refused** rather than ignored -- a caller
    sending ``{"status": "failed"}`` here believes something that is not true,
    and a 200 would confirm it.
    """
    request_id, agent_id, scope, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and agent_id is not None
    key, key_error = _operation_key(request_id)
    if key_error is not None:
        return key_error
    data, data_error = _optional_json_object(request_id, allowed={"summary"})
    if data_error is not None:
        return data_error
    assert data is not None and key is not None
    service = current_app.config["VOSCUS_LIFECYCLE_SERVICE"]
    try:
        session, stored_summary = service.complete_session(
            session_id, agent_id=agent_id, project_scope=scope,
            status=SessionStatus.COMPLETED, summary=_summary_field(data),
            operation_key=key,
        )
    except (LifecycleConflictError, LifecycleNotFoundError, LifecycleTransitionError,
            DomainModelError, _BadRequest, ValueError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    return _terminal_session_response(request_id, session, stored_summary)


@lifecycle_blueprint.post("/sessions/<session_id>/cancel")
def cancel_session_explicitly(session_id: str):
    """Cancel a Session, stating why. See :func:`complete_session_explicitly`.

    ``summary`` is required here and carries the reason, which is the existing
    rule for a cancellation rather than a new one: the service's terminal
    evidence check refuses an empty or whitespace-only reason whichever route
    supplied it. An absent body is therefore a ``400`` too -- optional-body
    parsing is about how the bytes are read, not about what the route requires.
    Cancelling is permitted with open Runs and unresolved Executions -- it
    claims no success, so it gates on neither.
    """
    request_id, agent_id, scope, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and agent_id is not None
    key, key_error = _operation_key(request_id)
    if key_error is not None:
        return key_error
    # The SAME loader `/complete` uses, deliberately. The two new routes must
    # answer one malformed body identically; going through `_load` here made a
    # body with no Content-Type a 415 on this route and a 400 on its sibling,
    # for a mistake that is the same mistake. `summary` is still required --
    # `_required_string` below refuses an absent one -- so nothing is loosened
    # except which code names the failure.
    data, data_error = _optional_json_object(request_id, allowed={"summary"})
    if data_error is not None:
        return data_error
    assert data is not None and key is not None
    service = current_app.config["VOSCUS_LIFECYCLE_SERVICE"]
    try:
        session, stored_summary = service.cancel_session(
            session_id, agent_id=agent_id, project_scope=scope,
            # `_required_string` applies the same non-empty and 4096-character
            # rules PATCH applies, before the request reaches the service.
            summary=_required_string(data, "summary"), operation_key=key,
        )
    except (LifecycleConflictError, LifecycleNotFoundError, LifecycleTransitionError,
            DomainModelError, _BadRequest, ValueError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    return _terminal_session_response(request_id, session, stored_summary)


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


# ---------------------------------------------------------------------------
# List reads
#
# Agent-scoped throughout: every one goes through the service's key-resolving
# wrapper, which applies BOTH the Project and the agent predicate. There is no
# query parameter that widens any of these to another agent or another Project
# -- the operator equivalents are separate endpoints on a separate service, so
# the two authorization modes are different code paths rather than one path with
# a flag.
#
# Cursor-only. These are new surfaces, so there is no offset contract to
# preserve, and offering one would mean shipping a pagination mode the durable
# contract already rules out.
# ---------------------------------------------------------------------------


def _list_context(request_id: str, query_type, agent_id: str, scope):
    """Build the query, resolve the scope, and validate any cursor.

    Returns ``(query, key, position, scope_fingerprint, error)``.
    """
    params = {
        name: value for name, value in request.args.items() if name != "pagination"
    }
    try:
        query = query_type.from_params(params)
    except QueryValidationError as exc:
        return None, None, None, None, request_id_error(
            400, "invalid_request", str(exc), request_id,
        )
    if request.args.get("offset") is not None:
        return None, None, None, None, request_id_error(
            400, "invalid_request",
            "offset pagination is not supported; use cursor", request_id,
        )
    try:
        key = resolve_signing_key(current_app.config.get("VOSCUS_CURSOR_SIGNING_KEY"))
    except CursorSigningUnavailableError:
        return None, None, None, None, request_id_error(
            503, "cursor_signing_unavailable",
            "Cursor pagination is not configured", request_id,
        )
    service = current_app.config["VOSCUS_LIFECYCLE_SERVICE"]
    try:
        # Resolution IS the authorization: an agent without a grant gets the
        # same non-disclosing error as one naming a Project that does not exist.
        scope_fingerprint = service.scope_fingerprint_for(
            agent_id=agent_id, project_scope=scope,
        )
    except (LifecycleNotFoundError, sqlite3.Error) as exc:
        return None, None, None, None, _error(exc, request_id)

    position = None
    if query.cursor is not None:
        try:
            position = decode_cursor(
                query.cursor, key=key, query_kind=query_type.KIND,
                scope_fingerprint=scope_fingerprint,
                filter_fingerprint=query.filter_fingerprint(),
            )
        except InvalidCursorError:
            return None, None, None, None, request_id_error(
                400, "invalid_cursor", "cursor is invalid", request_id,
            )
    return query, key, position, scope_fingerprint, None


def _next_token(position, *, key, query, scope_fingerprint) -> str | None:
    if position is None:
        return None
    return encode_cursor(
        Cursor(
            query_kind=type(query).KIND,
            scope_fingerprint=scope_fingerprint,
            filter_fingerprint=query.filter_fingerprint(),
            sort_value=position[0], tiebreak_id=position[1],
        ),
        key=key,
    )


def _active_run_body(active_run, activity) -> dict[str, Any] | None:
    """The representative open Run beside a Session, or null when there is none."""
    if active_run is None:
        return None
    return {
        "run_id": active_run.run_id,
        "status": active_run.status,
        "objective": active_run.objective,
        # Null for a reserved PENDING Run, which has no start.
        "started_at": format_utc(active_run.started_at, name="started_at"),
        "last_activity_at": format_utc(activity),
    }


def _session_list_item(row, activity, summary, run_activity) -> dict[str, Any]:
    """One Session in a list body, with its child summary.

    Deliberately narrower than ``_session_body``: no ``request_id`` (it belongs
    to the envelope, not to each row) and no ``metadata`` (a list of large blobs
    is a payload problem, and the detail endpoint already returns it).

    The counts are **this caller's view**: every one carries the agent
    predicate, so another agent's Runs or Actions under the same Session are not
    counted here. ``last_activity_at`` is not filtered that way -- it is an
    entity fact derived from every trusted record on the Session, which is what
    lets the operator routes share one derivation. The divergence is intentional
    (docs/phase2-scope.md §7).

    ``final_outcome`` is read from this row's own ``status`` and is null while
    the Session is open. It is never inferred from child records: a Session with
    every Run succeeded has still not been declared complete by anyone, and
    reporting an outcome nobody recorded would invent history.
    """
    status = row["status"]
    return {
        "session_id": row["session_id"],
        "status": status,
        # Raw row strings through format_utc: a legacy Session may carry a
        # space-separated, offset-less value.
        "started_at": format_utc(row["started_at"], name="started_at"),
        "completed_at": format_utc(row["ended_at"], name="ended_at"),
        "last_activity_at": format_utc(activity),
        "failure_code": row["failure_code"],
        "failure_summary": row["failure_summary"],
        "summary": row["summary"],
        "run_count": summary.run_count,
        "active_run_count": summary.active_run_count,
        "action_count": summary.action_count,
        "decision_count": summary.decision_count,
        "execution_count": summary.execution_count,
        "final_outcome": (
            status if status in _TERMINAL_SESSION_STATUS_VALUES else None
        ),
        "active_run": _active_run_body(
            summary.active_run,
            run_activity.get(summary.active_run.run_id)
            if summary.active_run is not None else None,
        ),
    }


def _run_list_item(row, activity) -> dict[str, Any]:
    """One Run in a list body. See :func:`_session_list_item` on the field set."""
    started = format_utc(row["started_at"], name="started_at")
    completed = format_utc(row["completed_at"], name="completed_at")
    duration = None
    if row["started_at"] is not None and row["completed_at"] is not None:
        duration = (
            parse_timestamp(row["completed_at"], name="completed_at")
            - parse_timestamp(row["started_at"], name="started_at")
        ).total_seconds()
    return {
        "run_id": row["run_id"],
        "session_id": row["session_id"],
        "objective": row["objective"],
        "status": row["status"],
        "started_at": started,
        "completed_at": completed,
        "last_activity_at": format_utc(activity),
        "duration_seconds": duration,
        "failure_code": row["failure_code"],
        "failure_summary": row["failure_summary"],
        "summary": row["summary"],
    }


@lifecycle_blueprint.get("/sessions")
def list_sessions():  # pylint: disable=too-many-locals
    """The caller's own Sessions in one Project, oldest first."""
    request_id, agent_id, scope, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and agent_id is not None
    query, key, position, scope_fp, error = _list_context(
        request_id, SessionQuery, agent_id, scope,
    )
    if error is not None:
        return error
    service = current_app.config["VOSCUS_LIFECYCLE_SERVICE"]
    try:
        rows, nxt, activity, summaries, run_activity = service.sessions_page(
            agent_id=agent_id, project_scope=scope, query=query, cursor=position,
        )
    except (LifecycleNotFoundError, DomainModelError, QueryValidationError,
            sqlite3.Error) as exc:
        # QueryValidationError covers the `agent_id` filter naming another
        # agent. It is raised by the service rather than by query parsing,
        # because that is the boundary a direct caller cannot step around.
        return _error(exc, request_id)
    return jsonify({
        "sessions": [
            _session_list_item(
                row, activity.get(row["session_id"]),
                summaries[row["session_id"]], run_activity,
            )
            for row in rows
        ],
        "next_cursor": _next_token(
            nxt, key=key, query=query, scope_fingerprint=scope_fp,
        ),
        "request_id": request_id,
    }), 200


@lifecycle_blueprint.get("/runs")
def list_runs():
    """The caller's own Runs in one Project, newest first.

    ``session_id`` narrows to one Session; it is a filter, not the
    authorization, so naming another agent's Session simply matches nothing.
    """
    request_id, agent_id, scope, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and agent_id is not None
    query, key, position, scope_fp, error = _list_context(
        request_id, RunQuery, agent_id, scope,
    )
    if error is not None:
        return error
    service = current_app.config["VOSCUS_LIFECYCLE_SERVICE"]
    try:
        rows, nxt, activity = service.runs_page(
            agent_id=agent_id, project_scope=scope, query=query, cursor=position,
        )
    except (LifecycleNotFoundError, DomainModelError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    return jsonify({
        "runs": [_run_list_item(row, activity.get(row["run_id"])) for row in rows],
        "next_cursor": _next_token(
            nxt, key=key, query=query, scope_fingerprint=scope_fp,
        ),
        "request_id": request_id,
    }), 200


@lifecycle_blueprint.get("/sessions/<session_id>/runs")
def list_session_runs(session_id: str):  # pylint: disable=too-many-return-statements
    """The caller's own Runs within one Session.

    A convenience shape over ``GET /runs?session_id=...``; the Session is
    resolved through the same ownership predicate first, so an unknown or
    unowned Session is a non-disclosing 404 rather than an empty list.
    """
    request_id, agent_id, scope, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and agent_id is not None
    service = current_app.config["VOSCUS_LIFECYCLE_SERVICE"]
    try:
        service.get_session_for_agent(session_id, agent_id=agent_id, project_scope=scope)
    except (LifecycleNotFoundError, DomainModelError, sqlite3.Error) as exc:
        return _error(exc, request_id)

    if request.args.get("session_id") not in (None, session_id):
        return request_id_error(
            400, "invalid_request",
            "session_id conflicts with the path", request_id,
        )
    params = dict(request.args)
    params["session_id"] = session_id
    try:
        query = RunQuery.from_params(
            {k: v for k, v in params.items() if k != "pagination"}
        )
    except QueryValidationError as exc:
        return request_id_error(400, "invalid_request", str(exc), request_id)

    try:
        key = resolve_signing_key(current_app.config.get("VOSCUS_CURSOR_SIGNING_KEY"))
        scope_fp = service.scope_fingerprint_for(agent_id=agent_id, project_scope=scope)
    except CursorSigningUnavailableError:
        return request_id_error(
            503, "cursor_signing_unavailable",
            "Cursor pagination is not configured", request_id,
        )
    except (LifecycleNotFoundError, sqlite3.Error) as exc:
        return _error(exc, request_id)

    position = None
    if query.cursor is not None:
        try:
            position = decode_cursor(
                query.cursor, key=key, query_kind=RunQuery.KIND,
                scope_fingerprint=scope_fp,
                filter_fingerprint=query.filter_fingerprint(),
            )
        except InvalidCursorError:
            return request_id_error(400, "invalid_cursor", "cursor is invalid", request_id)

    try:
        rows, nxt, activity = service.runs_page(
            agent_id=agent_id, project_scope=scope, query=query, cursor=position,
        )
    except (LifecycleNotFoundError, DomainModelError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    return jsonify({
        "session_id": session_id,
        "runs": [_run_list_item(row, activity.get(row["run_id"])) for row in rows],
        "next_cursor": _next_token(
            nxt, key=key, query=query, scope_fingerprint=scope_fp,
        ),
        "request_id": request_id,
    }), 200


@lifecycle_blueprint.get("/actions")
def list_actions():
    """The caller's own Actions in one Project, newest first.

    Each carries its Decisions (outcome and risk band) and its ``PARENT_OF``
    parent. ``decision`` and ``risk_level`` filter on the Decisions with EXISTS
    semantics: an Action qualifies when at least one of its Decisions matches,
    and the body still lists them all, so a filtered and an unfiltered read of
    the same Action agree.

    Only fully linked Actions appear. A Phase 1 standalone Action has no Project
    linkage, so the scope predicate excludes it by construction; it stays
    readable through its own compatible path.
    """
    request_id, agent_id, scope, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and agent_id is not None
    query, key, position, scope_fp, error = _list_context(
        request_id, ActionQuery, agent_id, scope,
    )
    if error is not None:
        return error
    service = current_app.config["VOSCUS_LIFECYCLE_SERVICE"]
    try:
        models, nxt = service.actions_page(
            agent_id=agent_id, project_scope=scope, query=query, cursor=position,
        )
    except (LifecycleNotFoundError, DomainModelError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    return jsonify({
        "actions": models,
        "next_cursor": _next_token(
            nxt, key=key, query=query, scope_fingerprint=scope_fp,
        ),
        "request_id": request_id,
    }), 200
