"""Plain test factories shared across Voscus tests."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from voscus.engine.action_schema import (
    Action,
    ActionContext,
    ActionPermissions,
    ActionReversibility,
)
from voscus.engine.decision_engine import BlastRadius
from voscus.engine.policy_engine import PolicyRule, PolicySet
from voscus.engine.risk_score import DEFAULT_RISK_WEIGHTS, RiskScore

ACTION_ID = UUID("11111111-1111-4111-8111-111111111111")
ACTION_TIMESTAMP = datetime(2026, 6, 9, 12, 0, tzinfo=UTC)


def make_action(**overrides) -> Action:
    defaults = {
        "id": ACTION_ID,
        "timestamp": ACTION_TIMESTAMP,
        "agent_id": "test-agent",
        "action_type": "code_write",
        "execution_scope": "repository",
        "target_system": "github",
        "target_resource": "repo:org/project",
        "context": ActionContext(goal="Test action", plan=None, environment="staging"),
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


def make_action_dict(**overrides) -> dict:
    return make_action(**overrides).to_dict()


def make_rule(**overrides) -> PolicyRule:
    defaults = {
        "id": "test-rule",
        "conditions": {"action_type": "code_write"},
        "reason": "Test reason",
        "description": None,
    }
    defaults.update(overrides)
    return PolicyRule(**defaults)


def make_policy_set(**overrides) -> PolicySet:
    defaults = {
        "schema_version": "0.2.0",
        "policy_version": "2026.06.09",
        "name": "test-policy",
        "source": "test",
        "hard_blocks": (),
        "require_approval": (),
        "warn": (),
    }
    defaults.update(overrides)
    return PolicySet(**defaults)


def make_risk_score(level: float = 0.1) -> RiskScore:
    return RiskScore(
        security_risk=level,
        operational_risk=level,
        compliance_risk=level,
        financial_risk=level,
        weights=DEFAULT_RISK_WEIGHTS,
    )


def make_risk_score_dict(level: float = 0.1) -> dict:
    return make_risk_score(level).to_dict()


def make_blast_radius(**overrides) -> BlastRadius:
    defaults = {
        "affected_systems": ["github"],
        "affected_resources": ["repo:org/project"],
        "scope": "repository",
        "reversible": True,
    }
    defaults.update(overrides)
    return BlastRadius(**defaults)


def make_blast_radius_dict(**overrides) -> dict:
    return make_blast_radius(**overrides).to_dict()
