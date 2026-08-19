"""Security invariant tests for the Voscus decision API.

These tests verify that authentication, authorization, and binding guarantees
hold regardless of action content. They are separate from behavioral tests
so that regressions in security controls are immediately visible.
"""

import uuid

import pytest

from tests.factories import make_action_dict, make_policy_set, make_rule
from voscus.app import create_app
from voscus.config import Config
from voscus.engine.orchestrator import evaluate_action
from voscus.engine.types import FinalDecision


class SecurityTestConfig(Config):
    TESTING = True
    VOSCUS_AGENT_KEYS = {"agent-key": "test-agent", "other-key": "other-agent"}
    VOSCUS_ADMIN_KEY = "admin-secret"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_DB_PATH = ":memory:"
    MAX_CONTENT_LENGTH = 1_048_576


def _client(config=SecurityTestConfig):
    return create_app(config).test_client()


def _action_payload(agent_id: str = "test-agent", **overrides):
    d = make_action_dict(agent_id=agent_id, **overrides)
    return {"action": d}


def _decision_headers(api_key: str = "agent-key"):
    return {
        "X-Voscus-API-Key": api_key,
        "Idempotency-Key": f"idem-{uuid.uuid4()}",
    }


def _admin_headers(admin_key: str = "admin-secret"):
    return {"X-Voscus-Admin-Key": admin_key}


# ---------------------------------------------------------------------------
# A: Missing / invalid API key
# ---------------------------------------------------------------------------

def test_missing_api_key_returns_401():
    response = _client().post("/decisions", json=_action_payload())
    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "missing_api_key"


def test_unknown_api_key_returns_403():
    response = _client().post(
        "/decisions",
        json=_action_payload(),
        headers=_decision_headers("totally-wrong-key"),
    )
    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "invalid_api_key"


def test_admin_key_cannot_authorize_decisions():
    response = _client().post(
        "/decisions",
        json=_action_payload(),
        headers={"X-Voscus-API-Key": "admin-secret"},
    )
    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "invalid_api_key"


# ---------------------------------------------------------------------------
# B: Agent-ID binding
# ---------------------------------------------------------------------------

def test_api_key_mismatch_with_action_agent_id_returns_403():
    """Key for 'test-agent' cannot authorize an action for 'other-agent'."""
    payload = _action_payload(agent_id="other-agent")
    response = _client().post(
        "/decisions",
        json=payload,
        headers=_decision_headers("agent-key"),
    )
    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "agent_id_mismatch"


def test_correct_api_key_agent_binding_succeeds():
    payload = _action_payload(agent_id="test-agent")
    response = _client().post(
        "/decisions",
        json=payload,
        headers=_decision_headers("agent-key"),
    )
    assert response.status_code == 200


def test_each_agent_only_authorized_for_own_actions():
    """other-agent's key cannot authorize test-agent's action."""
    payload = _action_payload(agent_id="test-agent")
    response = _client().post(
        "/decisions",
        json=payload,
        headers=_decision_headers("other-key"),
    )
    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "agent_id_mismatch"


# ---------------------------------------------------------------------------
# C: Admin endpoint auth
# ---------------------------------------------------------------------------

def test_missing_admin_key_returns_401():
    response = _client().post("/admin/reload-policy")
    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "missing_admin_key"


def test_wrong_admin_key_returns_403():
    response = _client().post(
        "/admin/reload-policy",
        headers=_admin_headers("wrong-key"),
    )
    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "invalid_admin_key"


def test_decision_key_cannot_access_admin_endpoint():
    """An agent API key must not work for the admin endpoint."""
    response = _client().post(
        "/admin/reload-policy",
        headers={"X-Voscus-Admin-Key": "agent-key"},
    )
    assert response.status_code == 403


def test_valid_admin_key_triggers_policy_reload():
    response = _client().post(
        "/admin/reload-policy",
        headers=_admin_headers(),
    )
    assert response.status_code == 200
    body = response.get_json()
    assert body["status"] == "ok"
    assert "policy" in body
    assert body["policy"]["provider_version"] == 2
    assert body["policy"]["reload_scope"] == "process"
    assert body["policy"]["reload_duration_ms"] >= 0.0


def test_policy_reload_replaces_active_policy(tmp_path):
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(
        "\n".join(
            [
                'schema_version: "0.2.0"',
                'policy_version: "first"',
                'name: "first-policy"',
                'source: "test"',
            ]
        ),
        encoding="utf-8",
    )

    class ReloadConfig(SecurityTestConfig):
        VOSCUS_POLICY_PATH = str(policy_path)

    app = create_app(ReloadConfig)
    policy_path.write_text(
        "\n".join(
            [
                'schema_version: "0.2.0"',
                'policy_version: "second"',
                'name: "second-policy"',
                'source: "test"',
            ]
        ),
        encoding="utf-8",
    )

    response = app.test_client().post("/admin/reload-policy", headers=_admin_headers())

    assert response.status_code == 200
    provider = app.config["VOSCUS_POLICY_PROVIDER"]
    assert provider.get().name == "second-policy"
    assert provider.snapshot().version == 2


def test_failed_policy_reload_preserves_previous_policy(tmp_path):
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(
        "\n".join(
            [
                'schema_version: "0.2.0"',
                'policy_version: "first"',
                'name: "first-policy"',
                'source: "test"',
            ]
        ),
        encoding="utf-8",
    )

    class ReloadConfig(SecurityTestConfig):
        VOSCUS_POLICY_PATH = str(policy_path)

    app = create_app(ReloadConfig)
    provider = app.config["VOSCUS_POLICY_PROVIDER"]
    policy_path.write_text("not: a valid policy\n", encoding="utf-8")

    response = app.test_client().post("/admin/reload-policy", headers=_admin_headers())

    assert response.status_code == 422
    assert provider.get().name == "first-policy"
    assert provider.snapshot().version == 1


# ---------------------------------------------------------------------------
# D: Decision outcome invariants (engine-level, not HTTP)
# ---------------------------------------------------------------------------

def test_block_always_has_non_empty_explanation():
    policy = make_policy_set(hard_blocks=[make_rule(id="block-all")])
    result = evaluate_action(action=make_action_dict(), policy_set=policy)

    assert result.decision_result.decision == FinalDecision.BLOCK
    assert result.explanation.narrative
    assert result.explanation.recommended_action


def test_allow_explanation_has_no_triggered_rule_when_no_rules_match():
    policy = make_policy_set()
    result = evaluate_action(action=make_action_dict(), policy_set=policy)

    assert result.decision_result.decision == FinalDecision.ALLOW
    assert result.explanation.triggered_rule is None


def test_block_explanation_recommends_not_proceeding():
    policy = make_policy_set(hard_blocks=[make_rule(id="block-all")])
    result = evaluate_action(action=make_action_dict(), policy_set=policy)

    assert "Do not proceed" in result.explanation.recommended_action


def test_allow_explanation_recommends_proceeding():
    policy = make_policy_set()
    result = evaluate_action(action=make_action_dict(), policy_set=policy)

    assert result.explanation.recommended_action == "Proceed with the action."


def test_no_agent_keys_configured_returns_503():
    class NoKeysConfig(SecurityTestConfig):
        VOSCUS_AGENT_KEYS = {}

    response = _client(NoKeysConfig).post(
        "/decisions",
        json=_action_payload(),
        headers=_decision_headers(),
    )
    assert response.status_code == 503
    assert response.get_json()["error"]["code"] == "api_keys_not_configured"


def test_no_admin_key_configured_returns_503():
    class NoAdminConfig(SecurityTestConfig):
        VOSCUS_ADMIN_KEY = None

    response = _client(NoAdminConfig).post(
        "/admin/reload-policy",
        headers=_admin_headers(),
    )
    assert response.status_code == 503
    assert response.get_json()["error"]["code"] == "admin_key_not_configured"
