"""Integration tests for the full Voscus evaluation pipeline.

Tests cover two levels:
  1. Low-level: load_policy_file → evaluate_policy → make_decision (policy + decision layer)
  2. Full-chain: evaluate_action — the canonical pipeline including blast radius, risk, explanation
"""

from pathlib import Path

from tests.factories import make_action, make_blast_radius, make_risk_score
from voscus.engine.connector_observation import ConnectorObservation
from voscus.engine.decision_engine import make_decision
from voscus.engine.provenance import CONNECTOR_OBSERVED
from voscus.engine.orchestrator import EvaluationResult, evaluate_action
from voscus.engine.policy_engine import evaluate_policy, load_policy_file
from voscus.engine.types import FinalDecision

EXAMPLES_POLICY_PATH = Path("policies/examples.yaml")


# ---------------------------------------------------------------------------
# Low-level pipeline: evaluate_policy + make_decision
# ---------------------------------------------------------------------------

def test_pipeline_block_force_push_to_main():
    policy_set = load_policy_file(EXAMPLES_POLICY_PATH)
    action = make_action(
        action_type="code_write",
        target_system="github",
        payload={"raw_action": "force_push", "branch": "main"},
    )
    policy_result = evaluate_policy(action, policy_set)
    result = make_decision(action, policy_result, make_risk_score(0.1), make_blast_radius())

    assert result.decision == FinalDecision.BLOCK
    assert "block-github-main-force-push" in result.triggered_rules
    assert result.risk_threshold_triggered is None


def test_pipeline_allow_low_risk_no_policy_match():
    policy_set = load_policy_file(EXAMPLES_POLICY_PATH)
    action = make_action(
        action_type="code_write",
        target_system="github",
        target_resource="repo:org/feature-branch",
        payload={},
    )
    policy_result = evaluate_policy(action, policy_set)
    result = make_decision(action, policy_result, make_risk_score(0.1), make_blast_radius())

    assert result.decision == FinalDecision.ALLOW
    assert result.triggered_rules == ()
    assert result.risk_threshold_triggered is None


def test_pipeline_require_approval_via_iam_policy():
    policy_set = load_policy_file(EXAMPLES_POLICY_PATH)
    action = make_action(
        action_type="permission_grant",
        target_system="cloud",
        target_resource="iam:policy/example",
    )
    policy_result = evaluate_policy(action, policy_set)
    result = make_decision(action, policy_result, make_risk_score(0.1), make_blast_radius())

    assert result.decision == FinalDecision.ESCALATE
    assert "approval-cloud-iam-change" in result.triggered_rules
    assert result.risk_threshold_triggered is None


def test_pipeline_require_approval_via_high_risk():
    policy_set = load_policy_file(EXAMPLES_POLICY_PATH)
    action = make_action(
        action_type="data_access",
        target_system="internal",
        target_resource="db:reports/quarterly",
    )
    policy_result = evaluate_policy(action, policy_set)
    result = make_decision(action, policy_result, make_risk_score(0.95), make_blast_radius())

    assert result.decision == FinalDecision.ESCALATE
    assert result.triggered_rules == ()
    assert result.risk_threshold_triggered == "high_risk"


def test_pipeline_warn_via_banking_data_access():
    policy_set = load_policy_file(EXAMPLES_POLICY_PATH)
    action = make_action(
        action_type="data_access",
        target_system="banking",
        target_resource="customer-records",
    )
    policy_result = evaluate_policy(action, policy_set)
    result = make_decision(action, policy_result, make_risk_score(0.1), make_blast_radius())

    assert result.decision == FinalDecision.WARN
    assert "warn-banking-data-access" in result.triggered_rules
    assert result.risk_threshold_triggered is None


# ---------------------------------------------------------------------------
# Full-chain pipeline: evaluate_action (includes blast radius + risk + explanation)
# ---------------------------------------------------------------------------

def test_full_chain_block_force_push():
    policy_set = load_policy_file(EXAMPLES_POLICY_PATH)
    action = make_action(
        action_type="code_write",
        target_system="github",
        payload={"raw_action": "force_push", "branch": "main"},
    )
    result = evaluate_action(action=action, policy_set=policy_set)

    assert isinstance(result, EvaluationResult)
    assert result.decision_result.decision == FinalDecision.BLOCK
    assert "block-github-main-force-push" in result.decision_result.triggered_rules
    assert result.explanation.triggered_rule is not None
    assert "BLOCK" in result.explanation.narrative


def test_full_chain_allow_low_risk():
    policy_set = load_policy_file(EXAMPLES_POLICY_PATH)
    action = make_action(
        action_type="code_write",
        target_system="github",
        target_resource="repo:org/feature-branch",
        payload={},
    )
    result = evaluate_action(action=action, policy_set=policy_set)

    assert result.decision_result.decision == FinalDecision.ALLOW
    assert result.decision_result.triggered_rules == ()
    assert result.explanation.triggered_rule is None
    assert "ALLOW" in result.explanation.narrative


def test_full_chain_require_approval_iam():
    policy_set = load_policy_file(EXAMPLES_POLICY_PATH)
    action = make_action(
        action_type="permission_grant",
        target_system="cloud",
        target_resource="iam:policy/example",
    )
    result = evaluate_action(action=action, policy_set=policy_set)

    assert result.decision_result.decision == FinalDecision.ESCALATE
    assert "ESCALATE" in result.explanation.narrative


def test_full_chain_warn_banking():
    policy_set = load_policy_file(EXAMPLES_POLICY_PATH)
    action = make_action(
        action_type="data_access",
        target_system="banking",
        target_resource="customer-records",
    )
    result = evaluate_action(action=action, policy_set=policy_set)

    assert result.decision_result.decision == FinalDecision.WARN
    assert "WARN" in result.explanation.narrative


def test_full_chain_blast_radius_populated():
    # TRUST BOUNDARY: file inference reads observation.files_changed, never payload
    policy_set = load_policy_file(EXAMPLES_POLICY_PATH)
    action = make_action(target_system="github")
    obs = ConnectorObservation(
        source="test",
        files_changed=("services/auth/server.py", "services/billing/api.py"),
    )
    result = evaluate_action(
        action=action, policy_set=policy_set, observation=obs,
        facts_source=CONNECTOR_OBSERVED,
    )

    systems = result.blast_radius.affected_systems
    assert "auth" in systems
    assert "billing" in systems


def test_full_chain_evaluation_result_dict_has_all_sections():
    policy_set = load_policy_file(EXAMPLES_POLICY_PATH)
    result = evaluate_action(action=make_action(), policy_set=policy_set)
    d = result.to_dict()

    assert "decision" in d
    assert "triggered_rules" in d
    assert "blast_radius" in d
    assert "rich_explanation" in d
    assert isinstance(d["blast_radius"], dict)
    assert "is_reversible" in d["blast_radius"]   # canonical SoftwareBlastRadius field
    assert isinstance(d["rich_explanation"], dict)
    assert "narrative" in d["rich_explanation"]
