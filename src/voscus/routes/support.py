"""Shared route helpers for HTTP errors and header-key auth."""

from __future__ import annotations

from dataclasses import dataclass
import hmac
from typing import Any

from flask import Response, current_app, jsonify, request
from werkzeug.exceptions import BadRequest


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


def require_agent_for_action(principal: AuthenticatedPrincipal, action_data: Any) -> AuthResult:
    """Authorize an agent principal against the action payload's agent_id."""
    if principal.kind != "agent":
        return AuthResult(error=error_response(403, "invalid_agent", "Agent access required"))
    if isinstance(action_data, dict):
        action_agent_id = action_data.get("agent_id")
        if action_agent_id != principal.id:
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
