"""Integration tests for the full Voscus evaluation pipeline.

Chains load_policy_file → evaluate_policy → RiskScore → make_decision
using the real policies/examples.yaml file.
"""

from pathlib import Path

from voscus.engine.action_schema import (
    Action,
    ActionContext,
    ActionPermissions,
    ActionReversibility,
)
from voscus.engine.decision_engine import BlastRadius, make_decision
from voscus.engine.policy_engine import evaluate_policy, load_policy_file
from voscus.engine.risk_score import DEFAULT_RISK_WEIGHTS, RiskScore
from voscus.engine.types import FinalDecision

EXAMPLES_POLICY_PATH = Path("policies/examples.yaml")


def _make_action(**overrides) -> Action:
    defaults = {
        "agent_id": "pipeline-test-agent",
        "action_type": "code_write",
        "execution_scope": "repository",
        "target_system": "github",
        "target_resource": "repo:org/project",
        "context": ActionContext(goal="Pipeline test", plan=None, environment="staging"),
        "permissions": ActionPermissions(
            roles=["engineer"], can_override=False, requires_approval=False
        ),
        "reversibility": ActionReversibility(
            is_reversible=True, difficulty="easy", time_estimate=None
        ),
        "payload": {},
    }
    defaults.update(overrides)
    return Action(**defaults)


def _make_risk_score(level: float = 0.1) -> RiskScore:
    return RiskScore(
        security_risk=level,
        operational_risk=level,
        compliance_risk=level,
        financial_risk=level,
        weights=DEFAULT_RISK_WEIGHTS,
    )


def _make_blast_radius() -> BlastRadius:
    return BlastRadius(
        affected_systems=["github"],
        affected_resources=["repo:org/project"],
        scope="repository",
        reversible=True,
    )


def test_pipeline_block_force_push_to_main():
    policy_set = load_policy_file(EXAMPLES_POLICY_PATH)
    action = _make_action(
        action_type="code_write",
        target_system="github",
        payload={"raw_action": "force_push", "branch": "main"},
    )
    policy_result = evaluate_policy(action, policy_set)
    result = make_decision(action, policy_result, _make_risk_score(0.1), _make_blast_radius())

    assert result.decision == FinalDecision.BLOCK
    assert "block-github-main-force-push" in result.triggered_rules
    assert result.risk_threshold_triggered is None


def test_pipeline_allow_low_risk_no_policy_match():
    policy_set = load_policy_file(EXAMPLES_POLICY_PATH)
    action = _make_action(
        action_type="code_write",
        target_system="github",
        target_resource="repo:org/feature-branch",
        payload={},
    )
    policy_result = evaluate_policy(action, policy_set)
    result = make_decision(action, policy_result, _make_risk_score(0.1), _make_blast_radius())

    assert result.decision == FinalDecision.ALLOW
    assert result.triggered_rules == []
    assert result.risk_threshold_triggered is None


def test_pipeline_require_approval_via_iam_policy():
    policy_set = load_policy_file(EXAMPLES_POLICY_PATH)
    action = _make_action(
        action_type="permission_grant",
        target_system="cloud",
        target_resource="iam:policy/example",
    )
    policy_result = evaluate_policy(action, policy_set)
    result = make_decision(action, policy_result, _make_risk_score(0.1), _make_blast_radius())

    assert result.decision == FinalDecision.REQUIRE_APPROVAL
    assert "approval-cloud-iam-change" in result.triggered_rules
    assert result.risk_threshold_triggered is None


def test_pipeline_require_approval_via_high_risk():
    policy_set = load_policy_file(EXAMPLES_POLICY_PATH)
    action = _make_action(
        action_type="data_access",
        target_system="internal",
        target_resource="db:reports/quarterly",
    )
    policy_result = evaluate_policy(action, policy_set)
    result = make_decision(action, policy_result, _make_risk_score(0.95), _make_blast_radius())

    assert result.decision == FinalDecision.REQUIRE_APPROVAL
    assert result.triggered_rules == []
    assert result.risk_threshold_triggered == "gt_0.85"


def test_pipeline_warn_via_banking_data_access():
    policy_set = load_policy_file(EXAMPLES_POLICY_PATH)
    action = _make_action(
        action_type="data_access",
        target_system="banking",
        target_resource="customer-records",
    )
    policy_result = evaluate_policy(action, policy_set)
    result = make_decision(action, policy_result, _make_risk_score(0.1), _make_blast_radius())

    assert result.decision == FinalDecision.WARN
    assert "warn-banking-data-access" in result.triggered_rules
    assert result.risk_threshold_triggered is None
