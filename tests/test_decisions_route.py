"""Tests for the authenticated decision endpoint."""

import logging
import uuid

import pytest

from tests.factories import make_action_dict
from voscus.app import create_app
from voscus.config import Config
from voscus.db import domain_store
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
    return {
        "X-Voscus-API-Key": api_key,
        "Idempotency-Key": f"idem-{uuid.uuid4()}",
    }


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


def test_decisions_route_rejects_unknown_top_level_fields():
    """/decisions shares /evaluate's strict top-level allowlist (F-08).

    Unknown top-level fields (previously silently ignored) are now rejected with
    400 invalid_request. The generic message never echoes the attacker-controlled
    field name, so a caller-supplied observation/facts_source cannot be probed or
    influence provenance.
    """
    app = create_app(DecisionTestConfig)
    client = app.test_client()

    payload = _valid_payload(
        facts_source="connector_observed",
        observation={"secrets_detected": True},
        totally_bogus_field=12345,
    )
    response = client.post("/decisions", json=payload, headers=_headers())

    assert response.status_code == 400
    body = response.get_json()
    assert body["error"]["code"] == "invalid_request"
    assert body["error"]["message"] == "Request contains unsupported fields"
    for name in ("facts_source", "observation", "totally_bogus_field"):
        assert name not in body["error"]["message"]
    assert "request_id" in body


def test_decisions_route_allows_top_level_request_id():
    """request_id is on the shared allowlist and does not trigger rejection."""
    app = create_app(DecisionTestConfig)
    client = app.test_client()

    payload = _valid_payload(request_id="caller-rid-1")
    response = client.post("/decisions", json=payload, headers=_headers())

    assert response.status_code == 200
    assert response.get_json()["request_id"] == "caller-rid-1"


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


# ---------------------------------------------------------------------------
# F-09: server-assigned action_id at the untrusted ingress
# ---------------------------------------------------------------------------

_AGENT_SUPPLIED_ACTION_ID = "11111111-1111-4111-8111-111111111111"  # _valid_payload's action.id


def test_decisions_route_server_assigns_action_id():
    """The agent-supplied action.id is ignored; the persisted PK is server-assigned."""
    app = create_app(DecisionTestConfig)
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection

    assert _valid_payload()["action"]["id"] == _AGENT_SUPPLIED_ACTION_ID  # sanity
    response = client.post("/decisions", json=_valid_payload(), headers=_headers())
    assert response.status_code == 200

    row = conn.execute("SELECT action_id FROM actions").fetchone()
    assert row["action_id"] != _AGENT_SUPPLIED_ACTION_ID


def test_decisions_route_replayed_body_creates_distinct_actions():
    """F-09 regression: replaying the same body no longer collides on the PK (no 500)."""
    app = create_app(DecisionTestConfig)
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection

    body = _valid_payload()
    first = client.post("/decisions", json=body, headers=_headers())
    second = client.post("/decisions", json=body, headers=_headers())

    assert first.status_code == 200
    assert second.status_code == 200
    ids = [r["action_id"] for r in conn.execute("SELECT action_id FROM actions").fetchall()]
    assert len(ids) == 2
    assert len(set(ids)) == 2  # two distinct server-assigned ids


# Actions crafted against policies/examples.yaml to reach each decision outcome.
_OUTCOME_ACTIONS = {
    "ALLOW": {"action_type": "code_write", "target_system": "github",
              "target_resource": "repo:org/project", "payload": {}},
    "WARN": {"action_type": "data_access", "target_system": "banking"},
    "ESCALATE": {"action_type": "permission_grant", "target_system": "cloud"},
    "BLOCK": {"action_type": "code_write", "target_system": "github",
              "payload": {"raw_action": "force_push", "branch": "main"}},
}


def test_decisions_response_includes_persisted_ids():
    """POST /decisions returns the server-assigned action_id/decision_id, and they
    match the persisted records (sourced from the service, never fabricated)."""
    app = create_app(DecisionTestConfig)
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection

    resp = client.post("/decisions", json=_valid_payload(), headers=_headers())

    assert resp.status_code == 200
    body = resp.get_json()
    action_id, decision_id = body["action_id"], body["decision_id"]
    assert isinstance(action_id, str) and action_id
    assert isinstance(decision_id, str) and decision_id
    loaded = domain_store.load_decision(conn, decision_id)
    assert loaded is not None
    assert loaded.action_id == action_id


@pytest.mark.parametrize("outcome", ["ALLOW", "WARN", "ESCALATE", "BLOCK"])
def test_decisions_returns_ids_for_every_outcome(outcome):
    """action_id/decision_id are returned regardless of the decision outcome."""
    app = create_app(DecisionTestConfig)
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection

    action = make_action_dict(agent_id="test-agent", **_OUTCOME_ACTIONS[outcome])
    resp = client.post("/decisions", json={"action": action}, headers=_headers())

    assert resp.status_code == 200
    body = resp.get_json()
    assert body["decision"] == outcome
    assert body["action_id"] and body["decision_id"]
    loaded = domain_store.load_decision(conn, body["decision_id"])
    assert loaded is not None
    assert loaded.action_id == body["action_id"]


def test_decisions_response_preserves_request_id_and_existing_fields():
    """Adding the ids does not disturb request_id or the existing decision envelope."""
    app = create_app(DecisionTestConfig)
    client = app.test_client()
    resp = client.post(
        "/decisions", json=_valid_payload(), headers={**_headers(), "X-Request-ID": "req-xyz"}
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["request_id"] == "req-xyz"
    assert "decision" in body and "blast_radius" in body and "rich_explanation" in body
