"""Operator-authorized Project provisioning and deployment-scoped reads.

Every route here is **operator-only**. Agents read Projects indirectly, by
presenting a ``project_key`` that resolves to one they hold a grant for; they
never create Projects. Letting an agent call ``POST /projects`` would
reintroduce the implicit Project minting this contract exists to remove
(docs/phase2-scope.md §10.2).

Operator authority is **deployment-scoped** (§10.6 D8): Phase 2 is
single-tenant-per-deployment, so an authenticated operator may read any Project
here. ``project_id`` in a path selects the resource, not the caller's
permission. Consequently an absent Project is reported as a named
``project_not_found`` rather than the non-disclosing 404 the agent surface
uses — existence is not a secret from an operator.
"""

from __future__ import annotations

import sqlite3
from typing import Any
from uuid import uuid4

from flask import Blueprint, current_app, g, jsonify, request
from werkzeug.exceptions import RequestEntityTooLarge

from voscus.db.cursor import (
    Cursor,
    CursorSigningUnavailableError,
    InvalidCursorError,
    decode_cursor,
    encode_cursor,
    fingerprint,
    resolve_signing_key,
)
from voscus.db.listing import (
    ActionQuery,
    InvalidPageSizeError,
    MalformedCursorError,
    ProjectQuery,
    QueryValidationError,
    RunQuery,
    SessionQuery,
    UnsupportedFilterError,
)
from voscus.db.project_service import (
    ProjectConflictError,
    ProjectNotFoundError,
    ProjectOperatorReads,
    ProjectService,
)
from voscus.db.scopes import OperatorContext
from voscus.db.operation_ledger import (
    DEFAULT_PROJECT_SCOPE,
    ReservedScopeError,
    normalize_project_scope,
)
from voscus.db.last_activity import last_activity_for
from voscus.domain_model.common import DomainModelError, format_utc
from voscus.payload_safety import assess_payload_safety
from voscus.routes.support import (
    authorize_admin,
    inject_request_id,
    load_json_object_request,
    request_id_error,
    require_admin_principal,
    resolve_header_request_id,
)

projects_blueprint = Blueprint("projects", __name__)

_CREATE_FIELDS = {"project_key", "name", "description", "metadata", "grant_agent_ids"}

# Descriptive metadata only. `status` is deliberately absent: lifecycle state
# moves through POST /projects/{id}/archive, which is one auditable operation
# with its own transition rule, not a field an arbitrary PATCH can set.
# Identity (project_id, created_at, created_by) is absent because it is
# immutable, and migration 039 enforces that even against direct SQL.
_UPDATE_FIELDS = {"name", "description", "metadata"}
_MAX_LIMIT = 200

# Operator authority is deployment-scoped (§10.6 D8): `project_id` selects the
# RESOURCE, never the caller's permission, so there is no per-caller narrowing
# for a cursor to bind to. The scope fingerprint is a constant naming the
# surface -- deliberately not the operator's identity, which would make a cursor
# caller-bound and turn it into something authorization-adjacent.
_DEPLOYMENT_SCOPE = fingerprint({"surface": "projects_operator"})


@projects_blueprint.errorhandler(RequestEntityTooLarge)
def handle_request_entity_too_large(_: RequestEntityTooLarge):
    """Structured 413 for a body over ``MAX_CONTENT_LENGTH``.

    Without this, ``app.py``'s catch-all returns ``HTTPException`` instances
    unchanged -- deliberately, so standard status semantics survive -- and an
    oversized body would come back as Werkzeug's default HTML rather than the
    documented JSON error envelope. Every other route module carrying a body
    already registers this (``decisions``, ``evaluate``, ``executions``);
    ``projects`` was the gap, and the archive route's body contract now depends
    on it.

    The request id is recovered rather than minted. ``_context()`` resolves the
    id but does not stash it in ``g``, so the ``g``-only pattern used by the
    webhook blueprint would discard a perfectly good caller-supplied
    ``X-Request-ID`` on every oversized request. Re-reading the header is safe
    precisely because headers are readable regardless of the body-size limit --
    the same fallback ladder ``evaluate.py`` uses.
    """
    request_id = getattr(g, "voscus_request_id", None)
    if request_id is None:
        resolved_id, _present, header_error = resolve_header_request_id()
        request_id = resolved_id if header_error is None else str(uuid4())
    g.voscus_request_id = request_id
    return request_id_error(
        413, "payload_too_large", "Request payload is too large", request_id,
    )


class _BadRequest(ValueError):
    pass


def _context():
    """Operator-authenticate and return (request_id, operator_id, error)."""
    request_id, _present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return None, None, rid_error
    g.voscus_request_id = request_id
    auth = authorize_admin()
    if auth.error is not None:
        return None, None, inject_request_id(auth.error, request_id)
    assert auth.principal is not None
    authz = require_admin_principal(auth.principal)
    if authz.error is not None:
        return None, None, inject_request_id(authz.error, request_id)
    return request_id, auth.principal.id, None


def _operator_reads(connection, operator_id: str) -> ProjectOperatorReads:
    """Bind repository access to the already-authenticated operator."""
    return ProjectOperatorReads(
        connection, operator=OperatorContext(operator_id=operator_id),
    )


def _connection(request_id: str):
    service = current_app.config.get("VOSCUS_DB_SERVICE")
    if service is None:
        return None, request_id_error(
            503, "db_not_configured", "Project service is not available", request_id,
        )
    return service.connection, None


def _pagination(request_id: str):
    """Legacy offset pagination. Deprecated and frozen; see :func:`_cursor_mode`."""
    try:
        limit = int(request.args.get("limit", 50))
        offset = int(request.args.get("offset", 0))
    except ValueError:
        return None, None, request_id_error(
            400, "invalid_pagination", "limit and offset must be integers", request_id,
        )
    if limit < 1 or limit > _MAX_LIMIT or offset < 0:
        return None, None, request_id_error(
            400, "invalid_pagination",
            f"limit must be 1..{_MAX_LIMIT} and offset must not be negative", request_id,
        )
    return limit, offset, None


def _cursor_mode() -> bool:
    """Whether this request selected cursor pagination.

    The absence of ``offset`` cannot be the signal: it defaults to 0, so every
    legacy request looks identical to a first cursor page. And the FIRST cursor
    page carries no token either, so the token alone cannot be the signal.
    Hence an explicit opt-in, plus the token as an implicit one:

    ======================================  ==================================
    ``pagination=cursor``                   cursor mode (first page if no token)
    a ``cursor`` token                      cursor mode, implicitly
    neither                                 legacy offset mode, unchanged
    ``offset`` alongside either of the above  400 ``conflicting_pagination``
    ======================================  ==================================
    """
    return (
        request.args.get("pagination") == "cursor"
        or request.args.get("cursor") is not None
    )


def _cursor_context(request_id: str, query_kind: str, scope, filters):
    """Validate a cursor-mode request. Returns ``(key, position, error)``.

    ``position`` is ``None`` on the first page. The signing key is required only
    here, so a deployment that has not configured one keeps its legacy
    offset-mode reads working rather than losing the endpoint.
    """
    if request.args.get("offset") is not None:
        # Refused rather than silently ignored: a caller sending both has a
        # belief about where their page starts, and exactly one of the two
        # would be honoured.
        return None, None, request_id_error(
            400, "conflicting_pagination",
            "offset cannot be combined with cursor pagination", request_id,
        )
    try:
        key = resolve_signing_key(current_app.config.get("VOSCUS_CURSOR_SIGNING_KEY"))
    except CursorSigningUnavailableError:
        return None, None, request_id_error(
            503, "cursor_signing_unavailable",
            "Cursor pagination is not configured", request_id,
        )
    token = request.args.get("cursor")
    if token is None:
        return key, None, None
    try:
        decoded = decode_cursor(
            token, key=key, query_kind=query_kind,
            scope_fingerprint=scope, filter_fingerprint=filters,
        )
    except InvalidCursorError:
        return None, None, request_id_error(
            400, "invalid_cursor", "cursor is invalid", request_id,
        )
    return key, decoded, None


def _next_token(position, *, key, query_kind, scope, filters) -> str | None:
    if position is None:
        return None
    return encode_cursor(
        Cursor(
            query_kind=query_kind, scope_fingerprint=scope,
            filter_fingerprint=filters,
            sort_value=position[0], tiebreak_id=position[1],
        ),
        key=key,
    )


def _query(query_type, request_id: str):
    """Build a typed query from the request args, minus the mode controls."""
    params = {
        name: value for name, value in request.args.items()
        if name not in ("pagination", "offset")
    }
    try:
        return query_type.from_params(params), None
    except InvalidPageSizeError as exc:
        return None, request_id_error(
            400, "invalid_pagination", str(exc), request_id,
        )
    except MalformedCursorError as exc:
        return None, request_id_error(400, "invalid_cursor", str(exc), request_id)
    except UnsupportedFilterError as exc:
        return None, request_id_error(
            400, "unsupported_filter", str(exc), request_id,
        )
    except QueryValidationError as exc:
        return None, request_id_error(400, "invalid_request", str(exc), request_id)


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


def _create_body(request_id: str):
    """Load and gate the creation body. Returns (data, error)."""
    loaded = load_json_object_request(required_fields=("project_key", "name"))
    if loaded.error is not None:
        return None, inject_request_id(loaded.error, request_id)
    data = loaded.data
    assert data is not None
    unknown = sorted(set(data) - _CREATE_FIELDS)
    if unknown:
        return None, request_id_error(
            400, "invalid_request", f"Unknown field(s): {', '.join(unknown)}", request_id,
        )
    metadata = data.get("metadata", {})
    if not isinstance(metadata, dict):
        return None, request_id_error(
            400, "invalid_request", "metadata must be an object", request_id,
        )
    if not assess_payload_safety(metadata).safe:
        return None, request_id_error(
            400, "payload_rejected_unsafe",
            "Payload contains credential-like material", request_id,
        )
    return data, None


def _required_string(data: dict[str, Any], field: str) -> str:
    value = data.get(field)
    if not isinstance(value, str) or not value.strip():
        raise _BadRequest(f"{field} must be a non-empty string")
    return value.strip()


def _optional_string(data: dict[str, Any], field: str) -> str | None:
    value = data.get(field)
    if value is None:
        return None
    if not isinstance(value, str):
        raise _BadRequest(f"{field} must be a string or null")
    return value


def _grant_agent_ids(data: dict[str, Any]) -> tuple[str, ...]:
    raw = data.get("grant_agent_ids", [])
    if not isinstance(raw, list) or any(
        not isinstance(item, str) or not item.strip() for item in raw
    ):
        raise _BadRequest("grant_agent_ids must be a list of non-empty strings")
    return tuple(dict.fromkeys(item.strip() for item in raw))


def _project_body(project, keys: list[str], request_id: str) -> dict[str, Any]:
    """Serialize a Project. ``project_id`` is the durable identity; ``project_keys``
    are the caller-facing aliases that resolve to it (many keys, one Project)."""
    return {
        "project_id": project.project_id,
        "project_keys": keys,
        "name": project.name,
        "description": project.description,
        "status": project.status.value,
        "created_by": project.created_by,
        "created_at": format_utc(project.created_at),
        "updated_at": format_utc(project.updated_at),
        "metadata": dict(project.metadata),
        "request_id": request_id,
    }


def _listed_project_body(project, keys, counts, request_id: str) -> dict[str, Any]:
    """Serialize a list entry with cheap, reconstructible child counts."""
    return {
        **_project_body(project, keys, request_id),
        "session_count": counts.sessions,
        "run_count": counts.runs,
        "action_count": counts.actions,
    }


def _project_list_bodies(reads, projects, request_id: str) -> list[dict[str, Any]]:
    """Batch-enrich one Project page without adding per-row statements."""
    project_ids = [project.project_id for project in projects]
    keys = reads.project_keys_for(project_ids=project_ids)
    counts = reads.project_counts_for(project_ids=project_ids)
    return [
        _listed_project_body(
            project, keys[project.project_id], counts[project.project_id], request_id,
        )
        for project in projects
    ]


def _session_row_body(row) -> dict[str, Any]:
    """Serialize one operator Session row.

    Shared by both pagination modes deliberately: two copies would be two places
    for the field set to drift, and a caller switching from ``offset`` to
    ``cursor`` would silently get a different shape.

    Raw row strings pass through ``format_utc``: a legacy Session may carry a
    space-separated, offset-less value, and this operator list is the one Session
    surface that never went through a domain object on the way out.
    """
    return {
        "session_id": row["session_id"],
        "owner_agent_id": row["owner_agent_id"],
        "status": row["status"],
        "started_at": format_utc(row["started_at"], name="started_at"),
        "ended_at": format_utc(row["ended_at"], name="ended_at"),
        "summary": row["summary"],
    }


def _error(exc: Exception, request_id: str, *, conflict_code: str = "idempotency_conflict"):
    if isinstance(exc, ProjectConflictError):
        message = (
            "The idempotency key was reused for a different request"
            if conflict_code == "idempotency_conflict"
            else "The project changed concurrently"
        )
        return request_id_error(409, conflict_code, message, request_id)
    if isinstance(exc, ProjectNotFoundError):
        return request_id_error(404, "project_not_found", "Project not found", request_id)
    if isinstance(exc, _BadRequest):
        return request_id_error(400, "invalid_request", str(exc), request_id)
    if isinstance(exc, (DomainModelError, ReservedScopeError, ValueError)):
        return request_id_error(
            400, "invalid_request", "Request fields failed validation", request_id,
        )
    return request_id_error(
        503, "project_persistence_unavailable",
        "Project persistence is temporarily unavailable", request_id,
    )


@projects_blueprint.post("/projects")
def create_project():
    request_id, operator_id, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and operator_id is not None
    operation_key, key_error = _operation_key(request_id)
    if key_error is not None:
        return key_error
    data, body_error = _create_body(request_id)
    if body_error is not None:
        return body_error
    connection, conn_error = _connection(request_id)
    if conn_error is not None:
        return conn_error
    assert data is not None and operation_key is not None
    try:
        project_key = _required_string(data, "project_key")
        # The key shares the caller-supplied scope namespace, so it must clear
        # the same reserved-prefix gate agents' headers do. Otherwise an
        # operator could provision a key no agent is ever allowed to send.
        # The internal default sentinel is the one reserved spelling operators
        # must be able to provision: an absent agent header resolves to it.
        # Agents still cannot submit the literal sentinel in a header.
        if project_key != DEFAULT_PROJECT_SCOPE:
            normalize_project_scope(project_key)
        project, created = ProjectService(connection).create_project(
            project_key=project_key,
            name=_required_string(data, "name"),
            description=_optional_string(data, "description"),
            owner=operator_id,
            metadata=data.get("metadata", {}),
            grant_agent_ids=_grant_agent_ids(data),
            operation_key=operation_key,
        )
        keys = _operator_reads(connection, operator_id).project_keys(
            project_id=project.project_id,
        )
    except (ProjectConflictError, ProjectNotFoundError, DomainModelError,
            ReservedScopeError, _BadRequest, ValueError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    response = jsonify(_project_body(project, keys, request_id))
    response.status_code = 201 if created else 200
    response.headers["Location"] = f"/projects/{project.project_id}"
    return response


def _update_body(request_id: str):
    """Load and gate the PATCH body. Returns (fields, error)."""
    loaded = load_json_object_request(required_fields=())
    if loaded.error is not None:
        return None, inject_request_id(loaded.error, request_id)
    data = loaded.data
    assert data is not None
    if "status" in data:
        # Named explicitly rather than lumped in with unknown fields: `status` IS
        # a Project field, it simply is not reachable from here, and saying so
        # points the caller at the route that does move it.
        return None, request_id_error(
            400, "invalid_request",
            "status is not mutable through this route; "
            "use POST /projects/{project_id}/archive", request_id,
        )
    unknown = sorted(set(data) - _UPDATE_FIELDS)
    if unknown:
        return None, request_id_error(
            400, "invalid_request", f"Unknown field(s): {', '.join(unknown)}", request_id,
        )
    fields: dict[str, Any] = {}
    if "name" in data:
        fields["name"] = _required_string(data, "name")
    if "description" in data:
        fields["description"] = _optional_string(data, "description")
    if "metadata" in data:
        metadata = data["metadata"]
        if not isinstance(metadata, dict):
            return None, request_id_error(
                400, "invalid_request", "metadata must be an object", request_id,
            )
        if not assess_payload_safety(metadata).safe:
            return None, request_id_error(
                400, "payload_rejected_unsafe",
                "Payload contains credential-like material", request_id,
            )
        fields["metadata"] = metadata
    return fields, None


@projects_blueprint.patch("/projects/<project_id>")
def update_project(project_id: str):
    """Update descriptive Project metadata.

    No ``Idempotency-Key``: the operation is state-convergent, so a retry with
    the same body converges on the same row and there is no duplicate to guard
    against. A body that changes nothing returns 200 having written nothing --
    not even an audit event, which would otherwise record a mutation that never
    happened.
    """
    request_id, operator_id, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and operator_id is not None
    connection, conn_error = _connection(request_id)
    if conn_error is not None:
        return conn_error
    try:
        fields, body_error = _update_body(request_id)
        if body_error is not None:
            return body_error
        assert fields is not None
        project, _changed = ProjectService(connection).update_project(
            project_id=project_id, fields=fields, actor_id=operator_id,
        )
        keys = _operator_reads(connection, operator_id).project_keys(project_id=project_id)
    except (ProjectConflictError, ProjectNotFoundError, DomainModelError,
            _BadRequest, ValueError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    return jsonify(_project_body(project, keys, request_id)), 200


@projects_blueprint.post("/projects/<project_id>/archive")
def archive_project(project_id: str):
    """Archive a Project: retention, never deletion.

    Nothing is removed and no historical read is revoked. The single effect is
    that new Sessions are refused under this Project; Sessions already open keep
    their own lifecycle. Idempotent -- archiving an archived Project returns 200
    and emits no second event -- so it needs no ``Idempotency-Key`` either.

    Takes no request body, and enforces it rather than merely saying so.
    Archiving carries no parameters, so a body can only mean the caller expected
    it to change something -- silently discarding it is how
    ``{"status": "active"}`` earns a 200 and a false belief. Three outcomes, in
    precedence order:

    ==================================  ==========================
    body over ``MAX_CONTENT_LENGTH``    413 ``payload_too_large``
    any other non-empty body            400 ``invalid_request``
    genuinely bodyless                  200 (archive, or replay)
    ==================================  ==========================

    Size wins structurally, not by statement order: ``get_data()`` raises
    ``RequestEntityTooLarge`` before it can return bytes, so the 400 branch is
    unreachable for an oversized body. Nothing is parsed as JSON, so ``{}`` is
    refused like any other body -- it is not "empty enough", and treating it so
    would re-open exactly the hole this closes.

    Authorization runs first. A caller who cannot archive learns that, not
    whether their body was well-formed.
    """
    request_id, operator_id, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and operator_id is not None
    if request.get_data():
        return request_id_error(
            400, "invalid_request",
            "This endpoint takes no request body", request_id,
        )
    connection, conn_error = _connection(request_id)
    if conn_error is not None:
        return conn_error
    try:
        project, _changed = ProjectService(connection).archive_project(
            project_id=project_id, actor_id=operator_id,
        )
        keys = _operator_reads(connection, operator_id).project_keys(project_id=project_id)
    except (ProjectConflictError, ProjectNotFoundError, DomainModelError,
            ValueError, sqlite3.Error) as exc:
        # A lost archive race is a concurrent-modification conflict, not a
        # reused idempotency key -- the shared mapper's default would say the
        # wrong thing about a request that carries no key at all.
        return _error(exc, request_id, conflict_code="project_state_conflict")
    return jsonify(_project_body(project, keys, request_id)), 200


@projects_blueprint.get("/projects")
def list_projects():  # pylint: disable=too-many-return-statements
    """Every Project in the deployment, oldest first.

    Dual-mode: ``limit``/``offset`` is the legacy contract, frozen and
    deprecated; ``pagination=cursor`` selects keyset pagination and is required
    for filters. Both walk the SAME order and return the same list-entry shape.
    """
    request_id, operator_id, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and operator_id is not None
    connection, conn_error = _connection(request_id)
    if conn_error is not None:
        return conn_error

    if _cursor_mode():
        return _list_projects_by_cursor(request_id, connection, operator_id)

    if any(name in request.args for name in ("status", "created_from", "created_to")):
        return request_id_error(
            400, "invalid_request",
            "status, created_from and created_to require pagination=cursor",
            request_id,
        )

    limit, offset, page_error = _pagination(request_id)
    if page_error is not None:
        return page_error
    try:
        reads = _operator_reads(connection, operator_id)
        projects = reads.list_projects(limit=limit, offset=offset)
        # Keys and derived counts are each fetched once for the whole page,
        # keeping the endpoint at a fixed three statements rather than growing
        # with the number of Projects.
        body = _project_list_bodies(reads, projects, request_id)
    except sqlite3.Error as exc:
        return _error(exc, request_id)
    return jsonify({"projects": body, "request_id": request_id}), 200


def _list_projects_by_cursor(request_id: str, connection, operator_id: str):
    query, query_error = _query(ProjectQuery, request_id)
    if query_error is not None:
        return query_error
    filters = query.filter_fingerprint()
    key, position, cursor_error = _cursor_context(
        request_id, ProjectQuery.KIND, _DEPLOYMENT_SCOPE, filters,
    )
    if cursor_error is not None:
        return cursor_error
    try:
        reads = _operator_reads(connection, operator_id)
        projects, nxt = reads.list_projects_page(query=query, cursor=position)
        body = _project_list_bodies(reads, projects, request_id)
    except sqlite3.Error as exc:
        return _error(exc, request_id)
    return jsonify({
        "projects": body,
        "next_cursor": _next_token(
            nxt, key=key, query_kind=ProjectQuery.KIND,
            scope=_DEPLOYMENT_SCOPE, filters=filters,
        ),
        "request_id": request_id,
    }), 200


@projects_blueprint.get("/projects/<project_id>")
def get_project(project_id: str):
    request_id, operator_id, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and operator_id is not None
    connection, conn_error = _connection(request_id)
    if conn_error is not None:
        return conn_error
    try:
        reads = _operator_reads(connection, operator_id)
        project = reads.get_project(project_id=project_id)
        keys = reads.project_keys(project_id=project_id)
    except (ProjectNotFoundError, DomainModelError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    return jsonify(_project_body(project, keys, request_id)), 200


@projects_blueprint.get("/projects/<project_id>/sessions")
def list_project_sessions(project_id: str):
    """Every Session in the Project, **across all agents**.

    This is the read no agent credential can perform. It exists on the operator
    path precisely so that Project-wide visibility is never obtained by relaxing
    an agent-scoped query.
    """
    request_id, operator_id, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and operator_id is not None
    connection, conn_error = _connection(request_id)
    if conn_error is not None:
        return conn_error

    if _cursor_mode():
        return _list_sessions_by_cursor(
            request_id, connection, project_id, operator_id,
        )

    limit, offset, page_error = _pagination(request_id)
    if page_error is not None:
        return page_error
    try:
        reads = _operator_reads(connection, operator_id)
        reads.get_project(project_id=project_id)  # 404 before disclosing an empty list
        rows = reads.list_sessions_for_project(
            project_id=project_id, limit=limit, offset=offset,
        )
    except (ProjectNotFoundError, DomainModelError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    return jsonify({
        "project_id": project_id,
        "sessions": [_session_row_body(row) for row in rows],
        "request_id": request_id,
    }), 200


def _list_sessions_by_cursor(
    request_id: str, connection, project_id: str, operator_id: str,
):
    """Keyset page of a Project's Sessions, across every agent.

    The Project is resolved first, so an unknown one is a 404 rather than an
    empty page -- the same ordering the offset path uses, for the same reason.
    """
    query, query_error = _query(SessionQuery, request_id)
    if query_error is not None:
        return query_error
    # The Project is part of the query's identity, so a cursor minted for one
    # Project cannot resume a listing of another.
    scope = fingerprint({"surface": "project_sessions_operator", "project_id": project_id})
    filters = query.filter_fingerprint()
    key, position, cursor_error = _cursor_context(
        request_id, SessionQuery.KIND, scope, filters,
    )
    if cursor_error is not None:
        return cursor_error
    try:
        reads = _operator_reads(connection, operator_id)
        reads.get_project(project_id=project_id)
        rows, nxt = reads.list_sessions_page(
            project_id=project_id, query=query, cursor=position,
        )
    except (ProjectNotFoundError, DomainModelError, QueryValidationError,
            sqlite3.Error) as exc:
        return _error(exc, request_id)
    return jsonify({
        "project_id": project_id,
        "sessions": [_session_row_body(row) for row in rows],
        "next_cursor": _next_token(
            nxt, key=key, query_kind=SessionQuery.KIND, scope=scope, filters=filters,
        ),
        "request_id": request_id,
    }), 200


# ---------------------------------------------------------------------------
# Operator Run and detail reads.
#
# Every method these call lives on ProjectOperatorReads, which accepts NO agent
# identifier -- so a Project-wide read cannot be obtained by relaxing an
# agent-scoped one, and the agent path cannot be widened by passing None. The
# split is enforced by signature, and a structural test asserts it.
#
# `project_id` selects the RESOURCE, never the caller's permission (§10.6 D8):
# operator authority is deployment-wide, so an absent Project is reported as a
# named `project_not_found` rather than the non-disclosing 404 the agent surface
# uses. Existence is not a secret from an operator.
# ---------------------------------------------------------------------------


def _run_row_body(row) -> dict[str, Any]:
    """One operator Run row.

    Raw row strings through ``format_utc``: a legacy Run may carry a
    space-separated, offset-less value, and these rows never pass through a
    domain object on the way out.
    """
    return {
        "run_id": row["run_id"],
        "session_id": row["session_id"],
        "owner_agent_id": row["owner_agent_id"],
        "objective": row["objective"],
        "status": row["status"],
        "started_at": format_utc(row["started_at"], name="started_at"),
        "completed_at": format_utc(row["completed_at"], name="completed_at"),
        "failure_code": row["failure_code"],
        "failure_summary": row["failure_summary"],
        "summary": row["summary"],
    }


@projects_blueprint.get("/projects/<project_id>/runs")
def list_project_runs(project_id: str):  # pylint: disable=too-many-locals
    """Every Run in the Project, **across all agents**, newest first.

    Cursor-only: this is a new surface, so there is no offset contract to
    preserve. ``session_id`` optionally narrows to one Session.
    """
    request_id, operator_id, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and operator_id is not None
    connection, conn_error = _connection(request_id)
    if conn_error is not None:
        return conn_error

    query, query_error = _query(RunQuery, request_id)
    if query_error is not None:
        return query_error
    scope = fingerprint({"surface": "project_runs_operator", "project_id": project_id})
    filters = query.filter_fingerprint()
    key, position, cursor_error = _cursor_context(
        request_id, RunQuery.KIND, scope, filters,
    )
    if cursor_error is not None:
        return cursor_error
    try:
        reads = _operator_reads(connection, operator_id)
        reads.get_project(project_id=project_id)  # 404 before disclosing an empty list
        rows, nxt = reads.list_runs_page(
            project_id=project_id, query=query, cursor=position,
        )
    except (ProjectNotFoundError, DomainModelError, QueryValidationError,
            sqlite3.Error) as exc:
        return _error(exc, request_id)
    return jsonify({
        "project_id": project_id,
        "runs": [_run_row_body(row) for row in rows],
        "next_cursor": _next_token(
            nxt, key=key, query_kind=RunQuery.KIND, scope=scope, filters=filters,
        ),
        "request_id": request_id,
    }), 200


@projects_blueprint.get("/projects/<project_id>/sessions/<session_id>")
def get_project_session(project_id: str, session_id: str):
    """One Session in this Project, whichever agent owns it."""
    request_id, operator_id, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and operator_id is not None
    connection, conn_error = _connection(request_id)
    if conn_error is not None:
        return conn_error
    try:
        reads = _operator_reads(connection, operator_id)
        reads.get_project(project_id=project_id)
        row = reads.get_session_row(project_id=project_id, session_id=session_id)
        activity = last_activity_for(
            connection, scope="session_id", scope_ids=[session_id],
        )[session_id]
    except (ProjectNotFoundError, DomainModelError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    body = _session_row_body(row)
    body["last_activity_at"] = format_utc(activity)
    body["project_id"] = project_id
    body["request_id"] = request_id
    return jsonify(body), 200


@projects_blueprint.get("/projects/<project_id>/runs/<run_id>")
def get_project_run(project_id: str, run_id: str):
    """One Run in this Project, whichever agent owns it."""
    request_id, operator_id, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and operator_id is not None
    connection, conn_error = _connection(request_id)
    if conn_error is not None:
        return conn_error
    try:
        reads = _operator_reads(connection, operator_id)
        reads.get_project(project_id=project_id)
        row = reads.get_run_row(project_id=project_id, run_id=run_id)
        activity = last_activity_for(connection, scope="run_id", scope_ids=[run_id])[run_id]
    except (ProjectNotFoundError, DomainModelError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    body = _run_row_body(row)
    body["last_activity_at"] = format_utc(activity)
    body["project_id"] = project_id
    body["request_id"] = request_id
    return jsonify(body), 200


@projects_blueprint.get("/projects/<project_id>/actions")
def list_project_actions(project_id: str):  # pylint: disable=too-many-locals
    """Every Action in the Project, **across all agents**, newest first.

    Same read model as the agent surface, reached through the operator service.
    ``agent_id`` optionally narrows to one agent.
    """
    request_id, operator_id, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and operator_id is not None
    connection, conn_error = _connection(request_id)
    if conn_error is not None:
        return conn_error

    query, query_error = _query(ActionQuery, request_id)
    if query_error is not None:
        return query_error
    scope = fingerprint({"surface": "project_actions_operator", "project_id": project_id})
    filters = query.filter_fingerprint()
    key, position, cursor_error = _cursor_context(
        request_id, ActionQuery.KIND, scope, filters,
    )
    if cursor_error is not None:
        return cursor_error
    try:
        reads = _operator_reads(connection, operator_id)
        reads.get_project(project_id=project_id)
        models, nxt = reads.list_actions_page(
            project_id=project_id, query=query, cursor=position,
        )
    except (ProjectNotFoundError, DomainModelError, QueryValidationError,
            sqlite3.Error) as exc:
        return _error(exc, request_id)
    return jsonify({
        "project_id": project_id,
        "actions": models,
        "next_cursor": _next_token(
            nxt, key=key, query_kind=ActionQuery.KIND, scope=scope, filters=filters,
        ),
        "request_id": request_id,
    }), 200
