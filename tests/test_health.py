"""Tests for service health and liveness endpoints."""

from voscus.app import create_app


def test_index_returns_service_status():
    client = create_app().test_client()

    response = client.get("/")

    assert response.status_code == 200
    assert response.get_json() == {"service": "voscus-core", "status": "ok"}


def test_health_live_returns_ok():
    client = create_app().test_client()

    response = client.get("/health/live")

    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}


def test_health_returns_policy_loaded_true_when_policy_is_present():
    client = create_app().test_client()

    response = client.get("/health")

    assert response.status_code == 200
    body = response.get_json()
    assert body["status"] == "ok"
    assert body["policy"]["loaded"] is True


def test_health_returns_policy_loaded_false_when_no_provider():
    from flask import Flask

    app = Flask(__name__)
    app.config["VOSCUS_POLICY_PROVIDER"] = None
    client = app.test_client()

    from voscus.routes.health import health_blueprint

    app.register_blueprint(health_blueprint)

    response = client.get("/health")

    assert response.status_code == 200
    body = response.get_json()
    assert body["policy"]["loaded"] is False


def test_health_does_not_expose_policy_name_or_version():
    client = create_app().test_client()

    response = client.get("/health")

    body = response.get_json()
    assert "name" not in body.get("policy", {})
    assert "version" not in body.get("policy", {})
    assert "loaded_at" not in body.get("policy", {})
    assert "provider_version" not in body.get("policy", {})
