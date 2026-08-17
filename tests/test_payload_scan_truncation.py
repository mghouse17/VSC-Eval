"""Integration and audit tests for payload_contains_regex fail-closed truncation (C.3)."""

from __future__ import annotations

import json

import pytest

from tests.factories import make_action, make_blast_radius, make_risk_score
from voscus.app import create_app
from voscus.config import Config
from voscus.engine.decision_engine import DecisionResult
from voscus.engine.orchestrator import EvaluationContext, EvaluationResult, evaluate_action
from voscus.engine.policy_engine import PolicyEvaluationStats, load_policy_yaml
from voscus.engine.types import FinalDecision, PolicyDecision

_CRED_SCAN_YAML = """
schema_version: "0.2.0"
policy_version: "test.1"
name: test-cred-scan
source: "test"
hard_blocks:
  - id: block-credential-in-payload
    conditions:
      payload_contains_regex: "SECRET_KEY"
    reason: "Payloads containing credential patterns are blocked"
"""

_CRED_SCAN_POLICY = load_policy_yaml(_CRED_SCAN_YAML)


def _evaluate(action, policy=_CRED_SCAN_POLICY):
    """Run the full evaluation pipeline with stats threading."""
    stats = PolicyEvaluationStats()
    ctx = EvaluationContext(policy_stats=stats)
    return evaluate_action(action=action, policy_set=policy, context=ctx)


class TruncationTestConfig(Config):
    TESTING = True
    VOSCUS_AGENT_KEYS = {"test-key": "test-agent"}
    VOSCUS_ADMIN_KEY = "admin-secret"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_DB_PATH = ":memory:"
    MAX_CONTENT_LENGTH = 2_097_152  # 2 MB — large enough for 10 001-key test payloads


# ── Test 1: Large benign payload → BLOCK + node_limit in response ─────────


def test_large_benign_payload_blocks_with_visible_node_limit_reason():
    action = make_action(payload={f"k{i}": "safe" for i in range(10_001)})
    result = _evaluate(action)
    d = result.to_dict()
    assert d["decision"] == "BLOCK"
    assert d["payload_scan_stop_reason"] == "node_limit"


def test_credential_pattern_as_dict_key_is_blocked():
    """F-10: the hard-block rule fires when the token is only a dict KEY.

    Before key scanning this evaluated to ALLOW (the scanner read values only).
    """
    action = make_action(payload={"SECRET_KEY": "x"})
    result = _evaluate(action)
    d = result.to_dict()
    assert d["decision"] == "BLOCK"
    assert "block-credential-in-payload" in d["triggered_rules"]
    assert d["payload_scan_stop_reason"] is None


# ── Test 2: Deep benign payload → BLOCK + depth_limit in response ─────────


def test_deep_payload_blocks_with_visible_depth_limit_reason():
    nested: dict = {}
    node = nested
    for _ in range(11):
        node["child"] = {}
        node = node["child"]
    node["leaf"] = "safe"
    action = make_action(payload=nested)
    result = _evaluate(action)
    d = result.to_dict()
    assert d["decision"] == "BLOCK"
    assert d["payload_scan_stop_reason"] == "depth_limit"


# ── Test 3: Normal small safe payload → ALLOW + null stop reason ──────────


def test_normal_scan_exposes_null_stop_reason():
    action = make_action(payload={"status": "ok"})
    result = _evaluate(action)
    d = result.to_dict()
    assert d["decision"] == "ALLOW"
    assert d["payload_scan_stop_reason"] is None


# ── Test 4: Real regex match → BLOCK + null stop reason ──────────────────


def test_real_match_exposes_null_stop_reason():
    # Scan completes without truncation; the rule matched because the pattern was found.
    action = make_action(payload={"config": "SECRET_KEY"})
    result = _evaluate(action)
    d = result.to_dict()
    assert d["decision"] == "BLOCK"
    assert d["payload_scan_stop_reason"] is None


# ── Test 5: DecisionResult.to_dict() includes payload_scan_stop_reason ───


def test_decision_result_serializes_payload_scan_stop_reason():
    dr = DecisionResult(
        decision=FinalDecision.BLOCK,
        triggered_rules=("rule-1",),
        risk_scores=make_risk_score(),
        blast_radius=make_blast_radius(),
        explanation="Blocked by policy: rule-1",
        policy_decision=PolicyDecision.BLOCK,
        risk_threshold_triggered=None,
        policy_version="test.1",
        payload_scan_stop_reason="node_limit",
    )
    d = dr.to_dict()
    assert d["payload_scan_stop_reason"] == "node_limit"


# ── Test 6: Null stop reason present in response AND audit ────────────────


def test_payload_scan_stop_reason_present_in_response_even_when_null():
    """Key must exist in both JSON response and audit metadata even when value is null."""
    app = create_app(TruncationTestConfig)
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection

    payload = {
        "action": make_action(
            agent_id="test-agent",
            action_type="code_write",
            target_system="github",
            target_resource="repo:org/feature-branch",
            payload={},
        ).to_dict()
    }
    response = client.post(
        "/decisions", json=payload,
        headers={"X-Voscus-API-Key": "test-key", "Idempotency-Key": "idem-wide-list"},
    )
    assert response.status_code == 200

    body = response.get_json()
    assert "payload_scan_stop_reason" in body
    assert body["payload_scan_stop_reason"] is None

    row = conn.execute(
        "SELECT metadata_json FROM audit_log WHERE event_type = 'decision_recorded'"
    ).fetchone()
    assert row is not None
    meta = json.loads(row["metadata_json"])
    assert "payload_scan_stop_reason" in meta
    assert meta["payload_scan_stop_reason"] is None


# ── Test 7: node_limit stop reason in response AND audit metadata ─────────


def test_decision_audit_log_records_payload_scan_stop_reason():
    """Oversized payload triggers node_limit: stop reason appears in both response and audit."""
    app = create_app(TruncationTestConfig)
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection

    payload = {
        "action": make_action(
            agent_id="test-agent",
            action_type="code_write",
            target_system="github",
            target_resource="repo:org/feature-branch",
            payload={f"k{i}": "safe" for i in range(10_001)},
        ).to_dict()
    }
    response = client.post(
        "/decisions", json=payload,
        headers={"X-Voscus-API-Key": "test-key", "Idempotency-Key": "idem-wide-map"},
    )
    assert response.status_code == 200

    body = response.get_json()
    assert body["decision"] == "BLOCK"
    assert body["payload_scan_stop_reason"] == "node_limit"

    row = conn.execute(
        "SELECT metadata_json FROM audit_log WHERE event_type = 'decision_recorded'"
    ).fetchone()
    assert row is not None
    meta = json.loads(row["metadata_json"])
    assert "payload_scan_stop_reason" in meta
    assert meta["payload_scan_stop_reason"] == "node_limit"
