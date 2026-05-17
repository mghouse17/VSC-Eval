"""Tests for service health endpoints."""

from src.voscus import create_app


def test_index_returns_service_status():
    client = create_app().test_client()

    response = client.get("/")

    assert response.status_code == 200
    assert response.get_json() == {"service": "voscus-core", "status": "ok"}


def test_health_returns_healthy_status():
    client = create_app().test_client()

    response = client.get("/health")

    assert response.status_code == 200
    assert response.get_json() == {"service": "voscus-core", "status": "healthy"}

