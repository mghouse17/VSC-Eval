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

from flask import Blueprint, current_app, jsonify, request

from voscus.db.project_service import (
    ProjectConflictError,
    ProjectNotFoundError,
    ProjectOperatorReads,
    ProjectService,
)
from voscus.db.operation_ledger import (
    DEFAULT_PROJECT_SCOPE,
    ReservedScopeError,
    normalize_project_scope,
)
from voscus.domain_model.common import DomainModelError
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
_MAX_LIMIT = 200


class _BadRequest(ValueError):
    pass


def _context():
    """Operator-authenticate and return (request_id, operator_id, error)."""
    request_id, _present, rid_error = resolve_header_request_id()
    if rid_error is not None:
        return None, None, rid_error
    auth = authorize_admin()
    if auth.error is not None:
        return None, None, inject_request_id(auth.error, request_id)
    assert auth.principal is not None
    authz = require_admin_principal(auth.principal)
    if authz.error is not None:
        return None, None, inject_request_id(authz.error, request_id)
    return request_id, auth.principal.id, None


def _connection(request_id: str):
    service = current_app.config.get("VOSCUS_DB_SERVICE")
    if service is None:
        return None, request_id_error(
            503, "db_not_configured", "Project service is not available", request_id,
        )
    return service.connection, None


def _pagination(request_id: str):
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
        "created_at": project.created_at.isoformat(),
        "updated_at": project.updated_at.isoformat(),
        "metadata": dict(project.metadata),
        "request_id": request_id,
    }


def _error(exc: Exception, request_id: str):
    if isinstance(exc, ProjectConflictError):
        return request_id_error(
            409, "idempotency_conflict",
            "The idempotency key was reused for a different request", request_id,
        )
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
        keys = ProjectOperatorReads(connection).project_keys(project_id=project.project_id)
    except (ProjectConflictError, ProjectNotFoundError, DomainModelError,
            ReservedScopeError, _BadRequest, ValueError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    response = jsonify(_project_body(project, keys, request_id))
    response.status_code = 201 if created else 200
    response.headers["Location"] = f"/projects/{project.project_id}"
    return response


@projects_blueprint.get("/projects")
def list_projects():
    request_id, operator_id, context_error = _context()
    if context_error is not None:
        return context_error
    assert request_id is not None and operator_id is not None
    limit, offset, page_error = _pagination(request_id)
    if page_error is not None:
        return page_error
    connection, conn_error = _connection(request_id)
    if conn_error is not None:
        return conn_error
    try:
        reads = ProjectOperatorReads(connection)
        projects = reads.list_projects(limit=limit, offset=offset)
        body = [
            _project_body(p, reads.project_keys(project_id=p.project_id), request_id)
            for p in projects
        ]
    except (DomainModelError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    return jsonify({"projects": body, "request_id": request_id}), 200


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
        reads = ProjectOperatorReads(connection)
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
    limit, offset, page_error = _pagination(request_id)
    if page_error is not None:
        return page_error
    connection, conn_error = _connection(request_id)
    if conn_error is not None:
        return conn_error
    try:
        reads = ProjectOperatorReads(connection)
        reads.get_project(project_id=project_id)  # 404 before disclosing an empty list
        rows = reads.list_sessions_for_project(
            project_id=project_id, limit=limit, offset=offset,
        )
    except (ProjectNotFoundError, DomainModelError, sqlite3.Error) as exc:
        return _error(exc, request_id)
    return jsonify({
        "project_id": project_id,
        "sessions": [
            {
                "session_id": row["session_id"],
                "owner_agent_id": row["owner_agent_id"],
                "status": row["status"],
                "started_at": row["started_at"],
                "ended_at": row["ended_at"],
                "summary": row["summary"],
            }
            for row in rows
        ],
        "request_id": request_id,
    }), 200
