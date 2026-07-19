"""Shared route helpers for HTTP errors, header-key auth, and request IDs."""

from __future__ import annotations

import re
from dataclasses import dataclass
import hmac
from typing import Any
from uuid import uuid4

from flask import Response, current_app, jsonify, request
from werkzeug.exceptions import BadRequest

from voscus.engine.action_schema import Action
# Re-exported for existing consumers (routes/decisions.py, routes/evaluate.py)
# that import ENGINE_EVALUATION_ERRORS from this module. Canonical definition
# lives in voscus.engine.errors — Flask-independent, so non-web callers (the
# CLI) can use the same tuple without pulling Flask into their import graph.
from voscus.engine.errors import ENGINE_EVALUATION_ERRORS

__all__ = [
    "ENGINE_EVALUATION_ERRORS",
    "AuthenticatedPrincipal",
    "AuthResult",
    "RequestDataResult",
    "error_response",
    "inject_request_id",
    "request_id_error",
    "resolve_header_request_id",
    "apply_body_request_id",
    "check_agent_api_key",
    "authorize_admin",
    "require_admin_principal",
    "require_agent_for_action",
    "load_json_object_request",
    "reject_unknown_top_level_fields",
    "ALLOWED_TOP_LEVEL_REQUEST_FIELDS",
]

# Shared top-level request-body allowlist for the authenticated evaluation
# endpoints (POST /decisions and POST /evaluate). Both routes reject any other
# top-level field through reject_unknown_top_level_fields() so their request
# contracts cannot drift apart. Defined once here — the single source of truth.
ALLOWED_TOP_LEVEL_REQUEST_FIELDS = frozenset({"action", "request_id"})

# Printable ASCII only (0x20 space through 0x7E tilde). Rejects control
# characters (newlines, carriage returns, null bytes, etc.) before they can
# reach audit logs or downstream systems.
REQUEST_ID_RE = re.compile(r"^[\x20-\x7E]+$")
REQUEST_ID_MAX_LEN = 128


@dataclass(frozen=True, kw_only=True)
class AuthenticatedPrincipal:
    """Authenticated caller identity for route authorization decisions."""

    kind: str
    id: str


@dataclass(frozen=True, kw_only=True)
class AuthResult:
    """Result of authenticating a request."""

    principal: AuthenticatedPrincipal | None = None
    error: Response | None = None


@dataclass(frozen=True, kw_only=True)
class RequestDataResult:
    """Result of loading and validating a JSON object request body."""

    data: dict[str, Any] | None = None
    error: Response | None = None


def error_response(status_code: int, code: str, message: str):
    response = jsonify({"error": {"code": code, "message": message}})
    response.status_code = status_code
    return response


def inject_request_id(response: Response, request_id: str) -> Response:
    """Patch request_id into the JSON body of an existing Response object."""
    body = response.get_json(force=True, silent=True)
    if isinstance(body, dict):
        body["request_id"] = request_id
        new_response = jsonify(body)
        new_response.status_code = response.status_code
        return new_response
    return response


def request_id_error(status: int, code: str, message: str, request_id: str) -> Response:
    """Build an error_response and stamp it with the given request_id."""
    return inject_request_id(error_response(status, code, message), request_id)


def resolve_header_request_id() -> tuple[str, bool, Response | None]:
    """Validate the X-Request-ID header.

    Returns (request_id, header_was_present, error). When the header is absent,
    a fresh uuid4 is minted. When validation fails, the error response uses a
    fresh uuid4 as its own request_id (the caller's malformed value cannot be
    trusted for the id itself).
    """
    header_rid = request.headers.get("X-Request-ID", "").strip()
    if not header_rid:
        return str(uuid4()), False, None
    if len(header_rid) > REQUEST_ID_MAX_LEN:
        return (
            "",
            True,
            request_id_error(
                400, "invalid_request_id",
                "X-Request-ID must not exceed 128 characters",
                str(uuid4()),
            ),
        )
    if not REQUEST_ID_RE.match(header_rid):
        return (
            "",
            True,
            request_id_error(
                400, "invalid_request_id",
                "X-Request-ID must contain only printable ASCII characters",
                str(uuid4()),
            ),
        )
    return header_rid, True, None


def apply_body_request_id(data: dict[str, Any], request_id: str) -> tuple[str, Response | None]:
    """Validate an optional body request_id override.

    Only meaningful when the header was absent (callers decide whether to
    invoke this). Returns (possibly-updated request_id, error).
    """
    body_rid = data.get("request_id")
    if body_rid is None:
        return request_id, None
    if not isinstance(body_rid, str) or not body_rid.strip():
        return request_id, request_id_error(
            400, "invalid_request_id", "request_id must be a non-empty string", request_id,
        )
    if len(body_rid) > REQUEST_ID_MAX_LEN:
        return request_id, request_id_error(
            400, "invalid_request_id",
            "request_id must not exceed 128 characters",
            request_id,
        )
    if not REQUEST_ID_RE.match(body_rid):
        return request_id, request_id_error(
            400, "invalid_request_id",
            "request_id must contain only printable ASCII characters",
            request_id,
        )
    return body_rid.strip(), None


def check_agent_api_key() -> AuthResult:
    """Authenticate an agent API key from request headers."""
    agent_keys: dict[str, str] = current_app.config.get("VOSCUS_AGENT_KEYS") or {}
    if not agent_keys:
        return AuthResult(
            error=error_response(
                503, "api_keys_not_configured", "Agent API keys are not configured"
            )
        )
    supplied = request.headers.get("X-Voscus-API-Key")
    if not supplied:
        return AuthResult(
            error=error_response(401, "missing_api_key", "Missing X-Voscus-API-Key header")
        )
    # Iterate all keys with constant-time comparison to prevent timing attacks.
    # No early break on match — always evaluate every key.
    matched_agent_id: str | None = None
    for known_key, agent_id in agent_keys.items():
        if hmac.compare_digest(supplied, known_key):
            matched_agent_id = agent_id
    if matched_agent_id is None:
        return AuthResult(error=error_response(403, "invalid_api_key", "Invalid API key"))
    return AuthResult(principal=AuthenticatedPrincipal(kind="agent", id=matched_agent_id))


def authorize_admin() -> AuthResult:
    expected = current_app.config.get("VOSCUS_ADMIN_KEY")
    if not expected:
        return AuthResult(
            error=error_response(
                503, "admin_key_not_configured", "Admin key is not configured"
            )
        )
    supplied = request.headers.get("X-Voscus-Admin-Key")
    if not supplied:
        return AuthResult(
            error=error_response(401, "missing_admin_key", "Missing X-Voscus-Admin-Key header")
        )
    if not hmac.compare_digest(supplied, expected):
        return AuthResult(error=error_response(403, "invalid_admin_key", "Invalid admin key"))
    return AuthResult(principal=AuthenticatedPrincipal(kind="admin", id="admin"))


def require_admin_principal(principal: AuthenticatedPrincipal) -> AuthResult:
    """Authorize an already-authenticated admin principal."""
    if principal.kind != "admin":
        return AuthResult(error=error_response(403, "invalid_admin", "Admin access required"))
    return AuthResult(principal=principal)


def require_agent_for_action(
    principal: AuthenticatedPrincipal, action_data: Action | Any
) -> AuthResult:
    """Authorize an agent principal against the action's agent_id.

    Accepts either a canonical Action (preferred — compares
    action_data.agent_id directly, the same object the caller will evaluate)
    or a raw dict (legacy path, still used by /decisions for its
    pre-canonicalization authorization order). Any other type skips the
    agent_id comparison.
    """
    if principal.kind != "agent":
        return AuthResult(error=error_response(403, "invalid_agent", "Agent access required"))
    if isinstance(action_data, Action):
        action_agent_id: Any = action_data.agent_id
    elif isinstance(action_data, dict):
        action_agent_id = action_data.get("agent_id")
    else:
        action_agent_id = None
    if isinstance(action_data, (Action, dict)) and action_agent_id != principal.id:
        return AuthResult(
            error=error_response(
                403, "agent_id_mismatch", "API key does not match action agent_id"
            )
        )
    return AuthResult(principal=principal)


def load_json_object_request(*, required_fields: tuple[str, ...]) -> RequestDataResult:
    """Load a JSON object request and verify required top-level fields."""
    try:
        data = request.get_json(force=False, silent=False)
    except BadRequest:
        return RequestDataResult(
            error=error_response(400, "invalid_json", "Request body must be valid JSON")
        )

    if not isinstance(data, dict):
        return RequestDataResult(
            error=error_response(
                400, "invalid_request", "Request body must be a JSON object"
            )
        )

    missing = [key for key in required_fields if key not in data]
    if missing:
        message = f"Missing required request field(s): {', '.join(missing)}"
        return RequestDataResult(error=error_response(400, "invalid_request", message))

    return RequestDataResult(data=data)


def reject_unknown_top_level_fields(
    data: dict[str, Any], request_id: str
) -> Response | None:
    """Reject any top-level field outside ALLOWED_TOP_LEVEL_REQUEST_FIELDS.

    Returns a request-id-stamped 400 ``invalid_request`` response when ``data``
    contains any unsupported top-level field, or None when the body is clean.
    The message is generic and never echoes the attacker-controlled field name.
    Shared by POST /decisions and POST /evaluate so the two authenticated
    evaluation endpoints enforce one identical request-body contract.
    """
    if set(data) - ALLOWED_TOP_LEVEL_REQUEST_FIELDS:
        return request_id_error(
            400, "invalid_request", "Request contains unsupported fields", request_id
        )
    return None
