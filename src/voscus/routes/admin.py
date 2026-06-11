"""Admin endpoint for zero-downtime policy management."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request
from werkzeug.exceptions import BadRequest

from voscus.engine.policy_engine import PolicyValidationError, load_policy_file

admin_blueprint = Blueprint("admin", __name__)


def _error_response(status_code: int, code: str, message: str):
    response = jsonify({"error": {"code": code, "message": message}})
    response.status_code = status_code
    return response


def _authorize_admin():
    expected = current_app.config.get("VOSCUS_ADMIN_KEY")
    if not expected:
        return _error_response(
            503, "admin_key_not_configured", "Admin key is not configured"
        )
    supplied = request.headers.get("X-Voscus-Admin-Key")
    if not supplied:
        return _error_response(401, "missing_admin_key", "Missing X-Voscus-Admin-Key header")
    if supplied != expected:
        return _error_response(403, "invalid_admin_key", "Invalid admin key")
    return None


@admin_blueprint.post("/admin/reload-policy")
def reload_policy():
    """Reload the policy file from disk without restarting the server."""
    auth_error = _authorize_admin()
    if auth_error is not None:
        return auth_error

    try:
        policy_set = load_policy_file(current_app.config["VOSCUS_POLICY_PATH"])
    except (PolicyValidationError, BadRequest) as exc:
        return _error_response(422, "reload_failed", str(exc))

    current_app.config["VOSCUS_POLICY_SET"] = policy_set
    return jsonify(
        {
            "status": "ok",
            "policy": {
                "name": policy_set.name,
                "version": policy_set.policy_version,
            },
        }
    )
