"""Health and readiness endpoints."""

from flask import Blueprint, jsonify

from src.voscus.engine.action_schema import SCHEMA_VERSION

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
    return jsonify(
        {
            "service": "voscus-core",
            "status": "healthy",
            "schema_version": SCHEMA_VERSION,
        }
    )
