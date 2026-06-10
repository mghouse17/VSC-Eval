"""Tests for the authenticated decision endpoint."""

import pytest

from tests.factories import make_action_dict, make_blast_radius_dict, make_risk_score_dict
from voscus.app import create_app
from voscus.config import Config
from voscus.engine.policy_engine import PolicyValidationError


class DecisionTestConfig(Config):
    TESTING = True
    VOSCUS_API_KEY = "test-key"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    MAX_CONTENT_LENGTH = 1_048_576


def _client(config=DecisionTestConfig):
    return create_app(config).test_client()


def _valid_payload(**overrides):
    payload = {
        "action": make_action_dict(
            action_type="code_write",
            target_system="github",
            payload={"raw_action": "force_push", "branch": "main"},
        ),
        "risk_score": make_risk_score_dict(0.1),
        "blast_radius": make_blast_radius_dict(),
    }
    payload.update(overrides)
    return payload


def _headers(api_key: str = "test-key"):
    return {"X-Voscus-API-Key": api_key}


def test_decisions_endpoint_returns_decision_for_valid_request():
    response = _client().post("/decisions", json=_valid_payload(), headers=_headers())

    assert response.status_code == 200
    body = response.get_json()
    assert body["decision"] == "BLOCK"
    assert body["triggered_rules"] == ["block-github-main-force-push"]


def test_decisions_endpoint_rejects_missing_api_key():
    response = _client().post("/decisions", json=_valid_payload())

    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "missing_api_key"


def test_decisions_endpoint_rejects_invalid_api_key():
    response = _client().post("/decisions", json=_valid_payload(), headers=_headers("wrong"))

    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "invalid_api_key"


def test_decisions_endpoint_rejects_malformed_json():
    response = _client().post(
        "/decisions",
        data="{",
        content_type="application/json",
        headers=_headers(),
    )

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_json"


def test_decisions_endpoint_rejects_schema_validation_errors():
    payload = _valid_payload(action={**make_action_dict(), "payload": []})

    response = _client().post("/decisions", json=payload, headers=_headers())

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "validation_error"
    assert "payload must be a dictionary" in response.get_json()["error"]["message"]


def test_decisions_endpoint_rejects_missing_request_fields():
    payload = _valid_payload()
    del payload["risk_score"]

    response = _client().post("/decisions", json=payload, headers=_headers())

    assert response.status_code == 400
    assert response.get_json()["error"]["message"] == "Missing required request field(s): risk_score"


def test_decisions_endpoint_rejects_oversized_payload():
    class TinyPayloadConfig(DecisionTestConfig):
        MAX_CONTENT_LENGTH = 1

    response = _client(TinyPayloadConfig).post(
        "/decisions",
        data='{"too":"large"}',
        content_type="application/json",
        headers=_headers(),
    )

    assert response.status_code == 413
    assert response.get_json()["error"]["code"] == "payload_too_large"


def test_create_app_fails_fast_when_policy_cannot_load():
    class MissingPolicyConfig(DecisionTestConfig):
        VOSCUS_POLICY_PATH = "policies/not-found.yaml"

    with pytest.raises(PolicyValidationError, match="Cannot read policy file"):
        create_app(MissingPolicyConfig)
