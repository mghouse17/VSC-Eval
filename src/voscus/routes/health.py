"""Health and readiness endpoints."""

from flask import Blueprint, current_app, jsonify

from voscus.engine.action_schema import SCHEMA_VERSION
from voscus.policy_provider import PolicyProvider

health_blueprint = Blueprint("health", __name__)


@health_blueprint.get("/")
def index():
    return jsonify(
        {
            "service": "voscus-core",
            "status": "ok",
        }
    )


@health_blueprint.get("/health")
def health():
    provider: PolicyProvider | None = current_app.config.get("VOSCUS_POLICY_PROVIDER")
    policy = None
    if provider is not None:
        snapshot = provider.snapshot()
        policy = {
            "name": snapshot.policy_set.name,
            "version": snapshot.policy_set.policy_version,
            "provider_version": snapshot.version,
            "loaded_at": snapshot.last_loaded_at.isoformat(),
            "reload_scope": "process",
        }
    return jsonify(
        {
            "service": "voscus-core",
            "status": "healthy",
            "schema_version": SCHEMA_VERSION,
            "policy": policy,
        }
    )
