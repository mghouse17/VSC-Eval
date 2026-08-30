"""Admin endpoint for process-local policy management."""

from __future__ import annotations

import logging

from flask import Blueprint, current_app, jsonify

from voscus.domain_model.common import format_utc
from voscus.engine.policy_engine import PolicyValidationError
from voscus.policy_provider import PolicyProvider
from voscus.routes.support import authorize_admin, error_response, require_admin_principal

admin_blueprint = Blueprint("admin", __name__)
_log = logging.getLogger(__name__)


@admin_blueprint.post("/admin/reload-policy")
def reload_policy():
    """Reload the policy file for the current Flask process."""
    auth_result = authorize_admin()
    if auth_result.error is not None:
        return auth_result.error
    assert auth_result.principal is not None
    authorization = require_admin_principal(auth_result.principal)
    if authorization.error is not None:
        return authorization.error

    provider: PolicyProvider | None = current_app.config.get("VOSCUS_POLICY_PROVIDER")
    if provider is None:
        return error_response(503, "policy_not_loaded", "Policy provider is not configured")

    old_snapshot = provider.snapshot()
    try:
        policy_set = provider.reload()
    except PolicyValidationError:
        _log.warning("voscus.admin.reload_failed", exc_info=True)
        return error_response(422, "reload_failed", "Policy reload failed validation")

    svc = current_app.config.get("VOSCUS_DB_SERVICE")
    if svc is not None:
        try:
            svc.log_policy_reloaded(
                policy_name=policy_set.name,
                old_policy_version=old_snapshot.policy_set.policy_version,
                new_policy_version=policy_set.policy_version,
            )
        # An audit-write failure must never fail the reload itself.
        except Exception:  # pylint: disable=broad-except
            _log.warning("voscus.admin.policy_reload_audit_failed", exc_info=True)

    snapshot = provider.snapshot()
    _log.info(
        "voscus.admin.reload_ok policy=%s version=%s provider_version=%d duration_ms=%.1f",
        policy_set.name,
        policy_set.policy_version,
        snapshot.version,
        snapshot.last_load_duration_ms,
    )
    return jsonify(
        {
            "status": "ok",
            "policy": {
                "name": policy_set.name,
                "version": policy_set.policy_version,
                "provider_version": snapshot.version,
                "loaded_at": format_utc(snapshot.last_loaded_at),
                "reload_scope": "process",
                "reload_duration_ms": snapshot.last_load_duration_ms,
            },
        }
    )
