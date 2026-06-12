"""Shared route helpers for HTTP errors and header-key auth."""

from __future__ import annotations

import hmac

from flask import current_app, jsonify, request


def error_response(status_code: int, code: str, message: str):
    response = jsonify({"error": {"code": code, "message": message}})
    response.status_code = status_code
    return response


def check_agent_api_key() -> tuple[str | None, object]:
    """Return (agent_id, None) on success or (None, error_response) on failure."""
    agent_keys: dict[str, str] = current_app.config.get("VOSCUS_AGENT_KEYS") or {}
    if not agent_keys:
        return None, error_response(
            503, "api_keys_not_configured", "Agent API keys are not configured"
        )
    supplied = request.headers.get("X-Voscus-API-Key")
    if not supplied:
        return None, error_response(401, "missing_api_key", "Missing X-Voscus-API-Key header")
    agent_id = agent_keys.get(supplied)
    if agent_id is None:
        return None, error_response(403, "invalid_api_key", "Invalid API key")
    return agent_id, None


def authorize_admin():
    expected = current_app.config.get("VOSCUS_ADMIN_KEY")
    if not expected:
        return error_response(
            503, "admin_key_not_configured", "Admin key is not configured"
        )
    supplied = request.headers.get("X-Voscus-Admin-Key")
    if not supplied:
        return error_response(401, "missing_admin_key", "Missing X-Voscus-Admin-Key header")
    if not hmac.compare_digest(supplied, expected):
        return error_response(403, "invalid_admin_key", "Invalid admin key")
    return None
