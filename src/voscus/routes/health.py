"""Health and liveness endpoints."""

from flask import Blueprint, current_app, jsonify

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


@health_blueprint.get("/health/live")
def health_live():
    return jsonify({"status": "ok"})


@health_blueprint.get("/health")
def health():
    provider: PolicyProvider | None = current_app.config.get("VOSCUS_POLICY_PROVIDER")
    return jsonify(
        {
            "status": "ok",
            "policy": {"loaded": provider is not None},
        }
    )
