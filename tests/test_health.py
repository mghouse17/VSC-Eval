"""Tests for service health endpoints."""

from voscus.app import create_app
from voscus.engine.action_schema import SCHEMA_VERSION


def test_index_returns_service_status():
    client = create_app().test_client()

    response = client.get("/")

    assert response.status_code == 200
    assert response.get_json() == {"service": "voscus-core", "status": "ok"}


def test_health_returns_healthy_status():
    client = create_app().test_client()

    response = client.get("/health")

    assert response.status_code == 200
    body = response.get_json()
    assert body["service"] == "voscus-core"
    assert body["status"] == "healthy"
    assert body["schema_version"] == SCHEMA_VERSION
    assert body["policy"]["provider_version"] == 1
    assert body["policy"]["name"] == "default-policy"
    assert body["policy"]["reload_scope"] == "process"
