"""Admin endpoint for zero-downtime policy management."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify

from voscus.engine.policy_engine import PolicyValidationError
from voscus.policy_provider import PolicyProvider
from voscus.routes.support import authorize_admin, error_response

admin_blueprint = Blueprint("admin", __name__)


@admin_blueprint.post("/admin/reload-policy")
def reload_policy():
    """Reload the policy file from disk without restarting the server."""
    auth_error = authorize_admin()
    if auth_error is not None:
        return auth_error

    provider: PolicyProvider | None = current_app.config.get("VOSCUS_POLICY_PROVIDER")
    if provider is None:
        return error_response(503, "policy_not_loaded", "Policy provider is not configured")

    try:
        policy_set = provider.reload()
    except PolicyValidationError as exc:
        return error_response(422, "reload_failed", str(exc))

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
