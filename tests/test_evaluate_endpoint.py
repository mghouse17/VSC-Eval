"""Integration tests for the preview evaluation endpoint POST /evaluate."""

from __future__ import annotations

import logging
from unittest.mock import MagicMock, patch

import pytest

from tests.factories import make_action_dict
from voscus.app import create_app
from voscus.config import Config
from voscus.engine.action_schema import Action
from voscus.engine.decision_engine import DecisionEngineError
from voscus.engine.orchestrator import EvaluationResult, evaluate_action
from voscus.engine.policy_engine import PolicyValidationError, load_policy_file
from voscus.engine.risk_engine import RiskEngineError
from voscus.routes.support import AuthResult


class EvaluateTestConfig(Config):
    """Flask config for the /evaluate endpoint tests (in-memory DB, test keys)."""

    TESTING = True
    VOSCUS_AGENT_KEYS = {"test-key": "test-agent"}
    VOSCUS_ADMIN_KEY = "admin-secret"
    VOSCUS_POLICY_PATH = "tests/fixtures/policies/evaluate_endpoint.yaml"
    VOSCUS_DB_PATH = ":memory:"
    MAX_CONTENT_LENGTH = 1_048_576


def _client(config=EvaluateTestConfig):
    return create_app(config).test_client()


def _headers(api_key: str = "test-key"):
    return {"X-Voscus-API-Key": api_key}


def _valid_payload(**overrides):
    payload = {"action": make_action_dict(agent_id="test-agent")}
    payload.update(overrides)
    return payload


def _real_result() -> EvaluationResult:
    """A real EvaluationResult built via the actual engine, for use as a sentinel
    return value from patched evaluators — never constructed at module import."""
    policy_set = load_policy_file("tests/fixtures/policies/evaluate_endpoint.yaml")
    action_dict = make_action_dict(agent_id="test-agent")
    action = Action.from_dict(action_dict)
    return evaluate_action(
        action=action, policy_set=policy_set, observation=None, facts_source="unverified_input"
    )


# ---------------------------------------------------------------------------
# Successful evaluation
# ---------------------------------------------------------------------------


def test_evaluate_valid_action_returns_200():
    response = _client().post("/evaluate", json=_valid_payload(), headers=_headers())
    assert response.status_code == 200


def test_evaluate_returns_canonical_evaluation_result():
    response = _client().post("/evaluate", json=_valid_payload(), headers=_headers())
    body = response.get_json()
    expected_keys = {
        "decision", "triggered_rules", "risk_scores", "blast_radius", "explanation",
        "policy_decision", "risk_threshold_triggered", "policy_version",
        "payload_scan_stop_reason", "reasons", "rich_explanation", "facts_source",
        "request_id",
    }
    assert set(body.keys()) == expected_keys
    assert "escalation" not in body  # not fabricated — no such field on EvaluationResult


def test_evaluate_sets_unverified_facts_source():
    response = _client().post("/evaluate", json=_valid_payload(), headers=_headers())
    assert response.get_json()["facts_source"] == "unverified_input"


def test_evaluate_returns_policy_version():
    response = _client().post("/evaluate", json=_valid_payload(), headers=_headers())
    assert response.get_json()["policy_version"] == "evaluate-endpoint-test-1"


def test_evaluate_returns_canonical_blast_radius():
    response = _client().post("/evaluate", json=_valid_payload(), headers=_headers())
    blast_radius = response.get_json()["blast_radius"]
    for field in (
        "scope", "affected_systems", "affected_users", "is_reversible",
        "recovery_difficulty", "recovery_time_minutes", "human_summary",
        "version", "calculation_source",
    ):
        assert field in blast_radius
    assert "software_blast_radius" not in response.get_json()


def test_evaluate_returns_explanation():
    response = _client().post("/evaluate", json=_valid_payload(), headers=_headers())
    body = response.get_json()
    assert "rich_explanation" in body
    assert "narrative" in body["rich_explanation"]


# ---------------------------------------------------------------------------
# Decision behavior — derived from the test-owned policy + engine invariants
# ---------------------------------------------------------------------------


def test_evaluate_low_risk_code_write_returns_allow():
    # Default factory action: code_write, reversible/easy, staging (not
    # production), 1 system, unknown users, no security signals, no matching
    # policy rule -> overall_risk 0.0 < 0.50; code_write has no escalation floor.
    response = _client().post("/evaluate", json=_valid_payload(), headers=_headers())
    body = response.get_json()
    assert body["decision"] == "ALLOW"
    assert body["risk_scores"]["overall_risk"] == pytest.approx(0.0)


def test_evaluate_data_mutate_respects_escalation_floor():
    payload = _valid_payload(
        action=make_action_dict(agent_id="test-agent", action_type="data_mutate")
    )
    response = _client().post("/evaluate", json=payload, headers=_headers())
    body = response.get_json()
    assert body["decision"] == "ESCALATE"
    assert any("data_mutate" in reason for reason in body["reasons"])
    assert "REQUIRE_APPROVAL" not in str(body)


def test_evaluate_policy_rule_can_escalate():
    payload = _valid_payload(
        action=make_action_dict(
            agent_id="test-agent", action_type="config_change", target_system="sandbox"
        )
    )
    response = _client().post("/evaluate", json=payload, headers=_headers())
    body = response.get_json()
    assert body["decision"] == "ESCALATE"
    assert "escalate-sandbox-config" in body["triggered_rules"]


# ---------------------------------------------------------------------------
# Request validation
# ---------------------------------------------------------------------------


def test_evaluate_rejects_missing_json_body():
    response = _client().post(
        "/evaluate", data="", content_type="application/json", headers=_headers()
    )
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_json"


def test_evaluate_rejects_malformed_json():
    response = _client().post(
        "/evaluate", data="{", content_type="application/json", headers=_headers()
    )
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_json"


def test_evaluate_rejects_non_object_body():
    response = _client().post("/evaluate", json=[1, 2, 3], headers=_headers())
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request"


def test_evaluate_rejects_missing_action():
    response = _client().post("/evaluate", json={}, headers=_headers())
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request"
    assert "action" in response.get_json()["error"]["message"]


def test_evaluate_rejects_non_object_action():
    response = _client().post("/evaluate", json={"action": "x"}, headers=_headers())
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_action"


def test_malformed_action_returns_400_not_403():
    # Regression for parse-before-authorize ordering: a malformed action must
    # be 400 even under a valid API key, never a misleading 403.
    response = _client().post("/evaluate", json={"action": "x"}, headers=_headers())
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_action"


def test_evaluate_rejects_missing_required_action_field():
    action = make_action_dict(agent_id="test-agent")
    del action["target_system"]
    response = _client().post("/evaluate", json={"action": action}, headers=_headers())
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_action"


def test_evaluate_rejects_invalid_action_type():
    action = make_action_dict(agent_id="test-agent")
    action["action_type"] = "definitely-not-a-real-type"
    response = _client().post("/evaluate", json={"action": action}, headers=_headers())
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_action"


def test_evaluate_rejects_invalid_nested_field_type():
    action = make_action_dict(agent_id="test-agent")
    action["payload"] = []
    response = _client().post("/evaluate", json={"action": action}, headers=_headers())
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_action"


# ---------------------------------------------------------------------------
# Strict top-level request schema (allowlist, not a denylist)
# ---------------------------------------------------------------------------


def test_evaluate_rejects_unknown_top_level_fields():
    payload = _valid_payload(wat=1)
    response = _client().post("/evaluate", json=payload, headers=_headers())
    assert response.status_code == 400
    body = response.get_json()
    assert body["error"]["code"] == "invalid_request"
    assert "wat" not in response.get_data(as_text=True)


def test_evaluate_rejects_client_policy_selection():
    for field in ("policy_set", "policy_version"):
        payload = _valid_payload(**{field: "attacker-chosen"})
        response = _client().post("/evaluate", json=payload, headers=_headers())
        assert response.status_code == 400
        assert response.get_json()["error"]["code"] == "invalid_request"


def test_evaluate_rejects_client_risk_or_decision_fields():
    for field in ("decision", "risk_scores", "blast_radius", "escalation"):
        payload = _valid_payload(**{field: {"forced": "ALLOW"}})
        response = _client().post("/evaluate", json=payload, headers=_headers())
        assert response.status_code == 400
        assert response.get_json()["error"]["code"] == "invalid_request"


# ---------------------------------------------------------------------------
# Trust boundary
# ---------------------------------------------------------------------------


def test_evaluate_does_not_accept_client_facts_source():
    payload = _valid_payload(facts_source="connector_observed")
    response = _client().post("/evaluate", json=payload, headers=_headers())
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request"


def test_evaluate_does_not_accept_connector_observation():
    payload = _valid_payload(observation={"source": "github", "services": ["auth"]})
    response = _client().post("/evaluate", json=payload, headers=_headers())
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request"


def test_evaluate_payload_only_risk_claims_are_not_authoritative():
    action = make_action_dict(
        agent_id="test-agent",
        payload={
            "users_affected": 500_000,
            "environment": "production",
            "services": ["infra", "payments", "auth"],
            "critical": True,
        },
    )
    response = _client().post("/evaluate", json={"action": action}, headers=_headers())
    body = response.get_json()
    assert response.status_code == 200
    assert body["decision"] == "ALLOW"
    assert body["blast_radius"]["affected_users"] is None  # not the claimed 500_000
    assert body["blast_radius"]["scope"] != "critical"


def test_evaluate_always_uses_unverified_input_provenance():
    for action_type in ("code_write", "data_mutate", "config_change"):
        action = make_action_dict(agent_id="test-agent", action_type=action_type)
        response = _client().post("/evaluate", json={"action": action}, headers=_headers())
        assert response.get_json()["facts_source"] == "unverified_input"


# ---------------------------------------------------------------------------
# Policy retrieval
# ---------------------------------------------------------------------------


def test_evaluate_returns_503_when_policy_provider_is_missing():
    app = create_app(EvaluateTestConfig)
    del app.config["VOSCUS_POLICY_PROVIDER"]
    client = app.test_client()
    response = client.post("/evaluate", json=_valid_payload(), headers=_headers())
    assert response.status_code == 503
    assert response.get_json()["error"]["code"] == "policy_not_loaded"


def test_evaluate_returns_503_when_policy_snapshot_is_absent():
    app = create_app(EvaluateTestConfig)
    app.config["VOSCUS_POLICY_PROVIDER"].get = MagicMock(return_value=None)
    client = app.test_client()
    response = client.post("/evaluate", json=_valid_payload(), headers=_headers())
    assert response.status_code == 503
    assert response.get_json()["error"]["code"] == "policy_not_loaded"


def test_evaluate_policy_loading_failure_is_sanitized(caplog):
    app = create_app(EvaluateTestConfig)
    app.config["VOSCUS_POLICY_PROVIDER"].get = MagicMock(
        side_effect=PolicyValidationError("policy-path-secret-marker")
    )
    client = app.test_client()
    with caplog.at_level(logging.INFO):
        response = client.post("/evaluate", json=_valid_payload(), headers=_headers())
    assert response.status_code == 500
    assert response.get_json()["error"]["code"] == "evaluation_error"
    assert "policy-path-secret-marker" not in response.get_data(as_text=True)
    assert "policy-path-secret-marker" not in caplog.text


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------


def test_evaluate_engine_failure_returns_sanitized_500(caplog):
    with caplog.at_level(logging.ERROR, logger="voscus.routes.evaluate"):
        with patch(
            "voscus.routes.evaluate.evaluate_action",
            side_effect=RiskEngineError("secret-internal-token-xyz"),
        ):
            response = _client().post("/evaluate", json=_valid_payload(), headers=_headers())

    assert response.status_code == 500
    body = response.get_json()
    assert body["error"]["code"] == "evaluation_error"
    assert "secret-internal-token-xyz" not in response.get_data(as_text=True)
    for header_value in response.headers.values():
        assert "secret-internal-token-xyz" not in header_value
    assert "secret-internal-token-xyz" not in caplog.text


def test_evaluate_server_error_does_not_leak_exception_message():
    with patch(
        "voscus.routes.evaluate.evaluate_action",
        side_effect=DecisionEngineError("some-internal-decision-detail"),
    ):
        response = _client().post("/evaluate", json=_valid_payload(), headers=_headers())
    body = response.get_json()
    assert body["error"]["message"] == "The action could not be evaluated"
    assert "some-internal-decision-detail" not in response.get_data(as_text=True)


def test_invalid_action_error_does_not_echo_submitted_sensitive_value(caplog):
    marker = "marker-should-never-be-echoed-XYZ"
    action = make_action_dict(agent_id="test-agent")
    action["action_type"] = marker  # invalid enum value carrying the marker
    with caplog.at_level(logging.INFO):
        response = _client().post("/evaluate", json={"action": action}, headers=_headers())
    assert response.status_code == 400
    body = response.get_json()
    assert body["error"]["code"] == "invalid_action"
    assert body["error"]["message"] == "The action payload is invalid"
    assert marker not in response.get_data(as_text=True)
    for header_value in response.headers.values():
        assert marker not in header_value
    assert marker not in caplog.text


def test_global_exception_handler_preserves_http_exception_status():
    response = _client().get("/this-route-does-not-exist")
    assert response.status_code == 404


def test_evaluate_method_not_allowed_is_not_converted_to_internal_error():
    response = _client().get("/evaluate")
    assert response.status_code == 405


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------


def test_evaluate_logs_success_metadata_without_payload(caplog):
    marker = "payload-secret-marker"
    action = make_action_dict(agent_id="test-agent", payload={"note": marker})
    with caplog.at_level(logging.INFO, logger="voscus.routes.evaluate"):
        response = _client().post("/evaluate", json={"action": action}, headers=_headers())
    assert response.status_code == 200

    records = [
        r for r in caplog.records
        if r.name == "voscus.routes.evaluate"
        and r.getMessage() == "voscus.evaluate.request_completed"
    ]
    assert len(records) == 1
    record = records[0]
    assert record.request_id
    assert record.action_id
    assert record.decision == "ALLOW"
    assert record.policy_version == "evaluate-endpoint-test-1"
    assert record.facts_source == "unverified_input"
    assert record.status_code == 200
    assert marker not in caplog.text


def test_evaluate_logs_failure_metadata_without_request_body(caplog):
    with caplog.at_level(logging.INFO, logger="voscus.routes.evaluate"):
        response = _client().post("/evaluate", json={"action": "x"}, headers=_headers())
    assert response.status_code == 400

    records = [
        r for r in caplog.records
        if r.name == "voscus.routes.evaluate"
        and r.getMessage() == "voscus.evaluate.request_completed"
    ]
    assert len(records) == 1
    assert records[0].error_code == "invalid_action"
    assert records[0].status_code == 400
    assert records[0].request_id


def test_evaluate_logs_every_response_exactly_once(caplog):
    with caplog.at_level(logging.INFO, logger="voscus.routes.evaluate"):
        response = _client().post("/evaluate", json=_valid_payload())  # no api key -> 401

    assert response.status_code == 401
    records = [
        r for r in caplog.records
        if r.name == "voscus.routes.evaluate"
        and r.getMessage() == "voscus.evaluate.request_completed"
    ]
    assert len(records) == 1
    assert records[0].status_code == 401

    caplog.clear()
    app = create_app(EvaluateTestConfig)
    del app.config["VOSCUS_POLICY_PROVIDER"]
    with caplog.at_level(logging.INFO, logger="voscus.routes.evaluate"):
        response = app.test_client().post("/evaluate", json=_valid_payload(), headers=_headers())
    assert response.status_code == 503
    records = [
        r for r in caplog.records
        if r.name == "voscus.routes.evaluate"
        and r.getMessage() == "voscus.evaluate.request_completed"
    ]
    assert len(records) == 1
    assert records[0].status_code == 503


def test_evaluate_unexpected_error_uses_global_500_handler_and_logs_once(caplog):
    marker = "unexpected-sensitive-marker"
    with caplog.at_level(logging.INFO):
        with patch(
            "voscus.routes.evaluate.evaluate_action",
            side_effect=RuntimeError(marker),
        ):
            response = _client().post("/evaluate", json=_valid_payload(), headers=_headers())

    assert response.status_code == 500
    body = response.get_json()
    assert body["error"]["code"] == "internal_error"
    assert body["request_id"]
    assert marker not in response.get_data(as_text=True)
    # Root-level capture across ALL loggers — global redaction guarantee.
    assert marker not in caplog.text

    records = [
        r for r in caplog.records
        if r.name == "voscus.routes.evaluate"
        and r.getMessage() == "voscus.evaluate.request_completed"
    ]
    assert len(records) == 1
    assert records[0].status_code == 500
    assert records[0].request_id == body["request_id"]


def test_evaluate_auth_failure_completion_log_contains_error_code(caplog):
    with caplog.at_level(logging.INFO, logger="voscus.routes.evaluate"):
        response = _client().post("/evaluate", json=_valid_payload(), headers=_headers("wrong"))
    assert response.status_code == 403
    records = [
        r for r in caplog.records
        if r.name == "voscus.routes.evaluate"
        and r.getMessage() == "voscus.evaluate.request_completed"
    ]
    assert len(records) == 1
    assert records[0].error_code == "invalid_api_key"
    assert records[0].status_code == 403


def test_evaluate_invalid_json_completion_log_contains_error_code(caplog):
    with caplog.at_level(logging.INFO, logger="voscus.routes.evaluate"):
        response = _client().post(
            "/evaluate", data="{", content_type="application/json", headers=_headers()
        )
    assert response.status_code == 400
    records = [
        r for r in caplog.records
        if r.name == "voscus.routes.evaluate"
        and r.getMessage() == "voscus.evaluate.request_completed"
    ]
    assert len(records) == 1
    assert records[0].error_code == "invalid_json"


def test_evaluate_invalid_request_id_log_matches_response_request_id(caplog):
    rid_with_ctrl = "bad\x00id"
    with caplog.at_level(logging.INFO, logger="voscus.routes.evaluate"):
        response = _client().post(
            "/evaluate", json=_valid_payload(),
            headers={**_headers(), "X-Request-ID": rid_with_ctrl},
        )
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request_id"
    response_rid = response.get_json()["request_id"]

    records = [
        r for r in caplog.records
        if r.name == "voscus.routes.evaluate"
        and r.getMessage() == "voscus.evaluate.request_completed"
    ]
    assert len(records) == 1
    assert records[0].request_id == response_rid


# ---------------------------------------------------------------------------
# Request size
# ---------------------------------------------------------------------------


def test_evaluate_oversized_request_returns_413():
    class TinyPayloadConfig(EvaluateTestConfig):
        """EvaluateTestConfig with a 1-byte body cap to force a 413."""

        MAX_CONTENT_LENGTH = 1

    response = _client(TinyPayloadConfig).post(
        "/evaluate", data='{"too":"large"}', content_type="application/json", headers=_headers(),
    )
    assert response.status_code == 413
    body = response.get_json()
    assert body["error"]["code"] == "payload_too_large"
    assert body["request_id"]


# ---------------------------------------------------------------------------
# Auth — project convention
# ---------------------------------------------------------------------------


def test_evaluate_requires_api_key():
    response = _client().post("/evaluate", json=_valid_payload())
    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "missing_api_key"


def test_evaluate_accepts_bearer_authorization_header():
    response = _client().post(
        "/evaluate", json=_valid_payload(), headers={"Authorization": "Bearer test-key"}
    )
    assert response.status_code == 200


def test_evaluate_rejects_non_bearer_authorization_header():
    response = _client().post(
        "/evaluate", json=_valid_payload(), headers={"Authorization": "Basic test-key"}
    )
    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "invalid_auth_scheme"


def test_evaluate_rejects_conflicting_auth_headers():
    response = _client().post(
        "/evaluate",
        json=_valid_payload(),
        headers={"Authorization": "Bearer test-key", "X-Voscus-API-Key": "other-key"},
    )
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "conflicting_auth"


def test_evaluate_accepts_matching_dual_auth_headers():
    response = _client().post(
        "/evaluate",
        json=_valid_payload(),
        headers={"Authorization": "Bearer test-key", "X-Voscus-API-Key": "test-key"},
    )
    assert response.status_code == 200


def test_evaluate_invalid_authorization_never_falls_back_to_legacy_key():
    # Frozen anti-bypass contract: a PRESENT, non-Bearer Authorization is
    # rejected end-to-end even when a VALID X-Voscus-API-Key is also supplied.
    # The valid legacy key must not authenticate the request (no 200).
    response = _client().post(
        "/evaluate",
        json=_valid_payload(),
        headers={"Authorization": "Basic test-key", "X-Voscus-API-Key": "test-key"},
    )
    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "invalid_auth_scheme"


def test_evaluate_rejects_agent_id_mismatch():
    action = make_action_dict(agent_id="different-agent")
    response = _client().post("/evaluate", json={"action": action}, headers=_headers())
    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "agent_id_mismatch"


def test_evaluate_authorizes_and_evaluates_same_canonical_action():
    captured: dict = {}
    template = _real_result()

    def fake_authorize(principal, action):
        captured["authorized_action"] = action
        return AuthResult(principal=principal)  # existing success contract: error=None

    def fake_evaluate(*, action, **_kwargs):
        captured["evaluated_action"] = action
        return template

    with patch(
        "voscus.routes.evaluate.require_agent_for_action", side_effect=fake_authorize
    ), patch("voscus.routes.evaluate.evaluate_action", side_effect=fake_evaluate):
        response = _client().post("/evaluate", json=_valid_payload(), headers=_headers())

    assert response.status_code == 200
    assert isinstance(captured["authorized_action"], Action)
    assert captured["authorized_action"] is captured["evaluated_action"]


# ---------------------------------------------------------------------------
# Request-ID integration
# ---------------------------------------------------------------------------


def test_evaluate_uses_body_request_id_when_header_is_absent():
    payload = _valid_payload(request_id="my-custom-request-id")
    response = _client().post("/evaluate", json=payload, headers=_headers())
    assert response.get_json()["request_id"] == "my-custom-request-id"


def test_evaluate_rejects_invalid_header_request_id():
    response = _client().post(
        "/evaluate", json=_valid_payload(),
        headers={**_headers(), "X-Request-ID": "bad\x00id"},
    )
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request_id"


def test_evaluate_rejects_invalid_body_request_id():
    payload = _valid_payload(request_id=12345)
    response = _client().post("/evaluate", json=payload, headers=_headers())
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request_id"


# ---------------------------------------------------------------------------
# Persistence boundary
# ---------------------------------------------------------------------------


def test_evaluate_does_not_persist_preview_result():
    app = create_app(EvaluateTestConfig)
    mock_svc = MagicMock()
    mock_svc.persist_evaluation.side_effect = AssertionError(
        "/evaluate must not persist preview evaluations"
    )
    app.config["VOSCUS_DB_SERVICE"] = mock_svc
    client = app.test_client()

    response = client.post("/evaluate", json=_valid_payload(), headers=_headers())

    assert response.status_code == 200
    mock_svc.persist_evaluation.assert_not_called()


# ---------------------------------------------------------------------------
# API contract
# ---------------------------------------------------------------------------


def test_evaluate_serializes_nullable_affected_users():
    response = _client().post("/evaluate", json=_valid_payload(), headers=_headers())
    body = response.get_json()
    assert body["blast_radius"]["affected_users"] is None


def test_evaluate_echoes_request_id():
    response = _client().post(
        "/evaluate", json=_valid_payload(), headers={**_headers(), "X-Request-ID": "echo-test-id"}
    )
    assert response.get_json()["request_id"] == "echo-test-id"
