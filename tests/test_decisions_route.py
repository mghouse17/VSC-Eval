"""Tests for the authenticated decision endpoint."""

import logging

import pytest

from tests.factories import make_action_dict
from voscus.app import create_app
from voscus.config import Config
from voscus.engine.action_schema import Action
from voscus.engine.policy_engine import PolicyValidationError


class DecisionTestConfig(Config):
    TESTING = True
    VOSCUS_AGENT_KEYS = {"test-key": "test-agent"}
    VOSCUS_ADMIN_KEY = "admin-secret"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_DB_PATH = ":memory:"
    MAX_CONTENT_LENGTH = 1_048_576


def _client(config=DecisionTestConfig):
    return create_app(config).test_client()


def _valid_payload(**overrides):
    payload = {
        "action": make_action_dict(
            agent_id="test-agent",
            action_type="code_write",
            target_system="github",
            payload={"raw_action": "force_push", "branch": "main"},
        ),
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


def test_decisions_endpoint_returns_canonical_blast_radius():
    response = _client().post("/decisions", json=_valid_payload(), headers=_headers())

    assert response.status_code == 200
    body = response.get_json()
    assert "blast_radius" in body
    assert isinstance(body["blast_radius"]["affected_systems"], list)
    assert "is_reversible" in body["blast_radius"]      # canonical SoftwareBlastRadius field
    assert "software_blast_radius" not in body          # removed — shape is under "blast_radius"


def test_decisions_endpoint_returns_rich_explanation():
    response = _client().post("/decisions", json=_valid_payload(), headers=_headers())

    assert response.status_code == 200
    body = response.get_json()
    assert "rich_explanation" in body
    assert "narrative" in body["rich_explanation"]
    assert "BLOCK" in body["rich_explanation"]["narrative"]


def test_decisions_endpoint_rejects_missing_api_key():
    response = _client().post("/decisions", json=_valid_payload())

    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "missing_api_key"


def test_decisions_endpoint_rejects_invalid_api_key():
    response = _client().post("/decisions", json=_valid_payload(), headers=_headers("wrong"))

    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "invalid_api_key"


def test_decisions_endpoint_rejects_agent_id_mismatch():
    payload = {
        "action": make_action_dict(
            agent_id="different-agent",
            action_type="code_write",
            target_system="github",
        )
    }
    response = _client().post("/decisions", json=payload, headers=_headers())

    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "agent_id_mismatch"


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
    payload = _valid_payload(action={**make_action_dict(agent_id="test-agent"), "payload": []})

    response = _client().post("/decisions", json=payload, headers=_headers())

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_action"
    assert "payload must be a dictionary" in response.get_json()["error"]["message"]


def test_decisions_endpoint_rejects_missing_action_field():
    response = _client().post("/decisions", json={}, headers=_headers())

    assert response.status_code == 400
    assert response.get_json()["error"]["message"] == "Missing required request field(s): action"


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


def test_decisions_endpoint_allow_returns_correct_decision():
    payload = {
        "action": make_action_dict(
            agent_id="test-agent",
            action_type="code_write",
            target_system="github",
            target_resource="repo:org/feature-branch",
            payload={},
        )
    }
    response = _client().post("/decisions", json=payload, headers=_headers())

    assert response.status_code == 200
    body = response.get_json()
    assert body["decision"] == "ALLOW"
    assert body["triggered_rules"] == []


def test_decisions_endpoint_engine_error_returns_500(caplog):
    """Engine-level errors (RiskEngineError, etc.) must return 500, not 400."""
    from unittest.mock import patch

    from voscus.engine.risk_engine import RiskEngineError

    with caplog.at_level(logging.ERROR, logger="voscus.routes.decisions"):
        with patch(
            "voscus.routes.decisions.evaluate_action",
            side_effect=RiskEngineError("internal-secret-policy-path"),
        ):
            response = _client().post("/decisions", json=_valid_payload(), headers=_headers())

    assert response.status_code == 500
    body = response.get_json()
    assert body["error"]["code"] == "engine_error"
    assert body["error"]["message"] == "Decision engine failed"
    assert "internal-secret-policy-path" not in response.get_data(as_text=True)
    # The redaction guarantee covers logs, not just the HTTP response.
    assert "internal-secret-policy-path" not in caplog.text

    records = [
        r
        for r in caplog.records
        if r.name == "voscus.routes.decisions" and r.levelno == logging.ERROR
    ]
    assert len(records) == 1
    assert records[0].getMessage() == "voscus.decisions.engine_failure"
    assert records[0].exception_type == "RiskEngineError"
    assert records[0].exc_info is None  # metadata-only — no traceback logged


def test_decisions_blast_radius_error_during_evaluation_returns_500():
    """A BlastRadiusError raised during evaluation (not construction) is a
    runtime engine failure — 500, not the 400 used for construction failures."""
    from unittest.mock import patch

    from voscus.engine.blast_radius import BlastRadiusError

    with patch(
        "voscus.routes.decisions.evaluate_action",
        side_effect=BlastRadiusError("runtime blast-radius failure"),
    ):
        response = _client().post("/decisions", json=_valid_payload(), headers=_headers())

    assert response.status_code == 500
    body = response.get_json()
    assert body["error"]["code"] == "engine_error"
    assert "runtime blast-radius failure" not in response.get_data(as_text=True)


def test_action_parsed_exactly_once_and_identity_preserved():
    """Action.from_dict() must be called once per request; persisted action must match evaluated one."""
    from unittest.mock import patch

    app = create_app(DecisionTestConfig)
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection

    captured: list[Action] = []
    real_from_dict = Action.from_dict

    def tracking_from_dict(data):
        action = real_from_dict(data)
        captured.append(action)
        return action

    with patch.object(Action, "from_dict", side_effect=tracking_from_dict):
        response = client.post("/decisions", json=_valid_payload(), headers=_headers())

    assert response.status_code == 200
    assert len(captured) == 1

    row = conn.execute("SELECT action_id, timestamp FROM actions").fetchone()
    assert str(captured[0].id) == row["action_id"]
    assert captured[0].timestamp.isoformat() == row["timestamp"]


def test_invalid_action_still_returns_400():
    """Moving Action.from_dict earlier must not break the 400 response for invalid actions."""
    bad_payload = {"action": {"agent_id": "test-agent"}}  # missing required fields
    response = _client().post("/decisions", json=bad_payload, headers=_headers())
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_action"


# ---------------------------------------------------------------------------
# Section K — Decision Contract (Group B)
# ---------------------------------------------------------------------------


def _escalate_payload():
    return {
        "action": make_action_dict(
            agent_id="test-agent",
            action_type="permission_grant",
            target_system="cloud",
        )
    }


def test_decisions_route_returns_escalate():
    response = _client().post("/decisions", json=_escalate_payload(), headers=_headers())
    assert response.status_code == 200
    body = response.get_json()
    assert body["decision"] == "ESCALATE"
    assert "REQUIRE_APPROVAL" not in str(body)


def test_decisions_route_response_includes_policy_version():
    response = _client().post("/decisions", json=_valid_payload(), headers=_headers())
    assert response.status_code == 200
    body = response.get_json()
    assert "policy_version" in body
    assert isinstance(body["policy_version"], str)
    assert body["policy_version"] != ""


# ---------------------------------------------------------------------------
# Response sanitization
# ---------------------------------------------------------------------------


def test_invalid_action_response_does_not_leak_raw_exception_text():
    payload = {"action": {**make_action_dict(agent_id="test-agent"), "payload": []}}
    response = _client().post("/decisions", json=payload, headers=_headers())
    assert response.status_code == 400
    body = response.get_json()
    assert body["error"]["code"] == "invalid_action"
    response_text = response.get_data(as_text=True)
    for forbidden in ("Traceback", "KeyError", "at 0x", "__init__"):
        assert forbidden not in response_text, f"{forbidden!r} found in response"
    assert body["error"]["message"]


# ---------------------------------------------------------------------------
# Section L — Edge cases (Task 4.7)
# ---------------------------------------------------------------------------


def test_current_decisions_route_ignores_unknown_fields_without_trusting_them():
    """Pin CURRENT behavior: /decisions has no strict top-level allowlist.

    Unlike POST /evaluate (which rejects unknown top-level fields), /decisions
    silently ignores them today. The SECURITY-relevant assertion is that a
    caller-supplied ``facts_source`` cannot influence provenance: the response
    and the persisted audit record both stay ``unverified_input``.

    Follow-up: consider making POST /decisions apply the same strict
    unknown-field rejection as /evaluate. This test pins today's behavior so a
    future hardening change reads as intentional, not a regression.
    """
    import json

    app = create_app(DecisionTestConfig)
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection

    payload = _valid_payload(
        facts_source="connector_observed",  # unknown top-level field, must be ignored
        observation={"secrets_detected": True},  # unknown top-level field, must be ignored
        totally_bogus_field=12345,
    )
    response = client.post("/decisions", json=payload, headers=_headers())

    assert response.status_code == 200
    body = response.get_json()
    # Supplied provenance did not take effect — the engine derived it.
    assert body["facts_source"] == "unverified_input"

    meta_row = conn.execute(
        "SELECT metadata_json FROM audit_log WHERE event_type = 'decision_recorded'"
    ).fetchone()
    assert json.loads(meta_row["metadata_json"])["facts_source"] == "unverified_input"


def test_decisions_returns_503_when_policy_provider_missing():
    app = create_app(DecisionTestConfig)
    app.config["VOSCUS_POLICY_PROVIDER"] = None
    response = app.test_client().post(
        "/decisions", json=_valid_payload(), headers=_headers()
    )
    assert response.status_code == 503
    assert response.get_json()["error"]["code"] == "policy_not_loaded"


def test_decisions_returns_503_when_db_service_missing():
    app = create_app(DecisionTestConfig)
    app.config["VOSCUS_DB_SERVICE"] = None
    response = app.test_client().post(
        "/decisions", json=_valid_payload(), headers=_headers()
    )
    assert response.status_code == 503
    assert response.get_json()["error"]["code"] == "db_not_configured"
