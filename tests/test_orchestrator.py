"""Tests for the canonical action evaluation orchestrator."""

import pytest

from tests.factories import (
    make_action,
    make_action_dict,
    make_policy_set,
    make_rule,
)
from voscus.engine.connector_observation import ConnectorObservation
from voscus.engine.explanation_engine import Explanation
from voscus.engine.blast_radius import SoftwareBlastRadius
from voscus.engine.decision_engine import DecisionResult
from voscus.engine.orchestrator import (
    EvaluationContext,
    EvaluationError,
    EvaluationResult,
    evaluate_action,
)
from voscus.engine.policy_engine import PolicyEvaluationStats
from voscus.engine.policy_engine import PolicySet
from voscus.engine.provenance import CONNECTOR_OBSERVED, UNVERIFIED_INPUT
from voscus.engine.types import FinalDecision


def test_evaluate_action_returns_evaluation_result():
    result = evaluate_action(
        action=make_action_dict(),
        policy_set=make_policy_set(),
    )

    assert isinstance(result, EvaluationResult)
    assert isinstance(result.decision_result, DecisionResult)
    assert isinstance(result.blast_radius, SoftwareBlastRadius)
    assert isinstance(result.explanation, Explanation)


def test_evaluate_action_allows_when_no_policy_or_risk_trigger():
    result = evaluate_action(
        action=make_action_dict(),
        policy_set=make_policy_set(),
    )

    assert result.decision_result.decision == FinalDecision.ALLOW
    assert result.decision_result.triggered_rules == ()


def test_evaluate_action_warns_for_warn_policy():
    policy = make_policy_set(warn=[make_rule(id="warn-code-write")])

    result = evaluate_action(
        action=make_action(),
        policy_set=policy,
    )

    assert result.decision_result.decision == FinalDecision.WARN
    assert result.decision_result.triggered_rules == ("warn-code-write",)


def test_evaluate_action_requires_approval_for_approval_policy():
    policy = make_policy_set(require_approval=[make_rule(id="approval-code-write")])

    result = evaluate_action(
        action=make_action_dict(),
        policy_set=policy,
    )

    assert result.decision_result.decision == FinalDecision.ESCALATE
    assert result.decision_result.triggered_rules == ("approval-code-write",)


def test_evaluate_action_blocks_for_hard_block_policy():
    policy = make_policy_set(hard_blocks=[make_rule(id="block-code-write")])

    result = evaluate_action(
        action=make_action_dict(),
        policy_set=policy,
    )

    assert result.decision_result.decision == FinalDecision.BLOCK
    assert result.decision_result.triggered_rules == ("block-code-write",)


def test_evaluate_action_rejects_invalid_action_input():
    with pytest.raises(EvaluationError, match="action must be"):
        evaluate_action(
            action="bad-action",  # type: ignore[arg-type]
            policy_set=make_policy_set(),
        )


def test_evaluate_action_rejects_invalid_policy_set_input():
    with pytest.raises(EvaluationError, match="policy_set must be"):
        evaluate_action(
            action=make_action(),
            policy_set="bad-policy",  # type: ignore[arg-type]
        )


def test_evaluate_action_rejects_policy_set_wrong_type():
    with pytest.raises(EvaluationError):
        evaluate_action(
            action=make_action(),
            policy_set=PolicySet,  # type: ignore[arg-type]
        )


def test_evaluation_result_to_dict_includes_all_sections():
    result = evaluate_action(
        action=make_action_dict(),
        policy_set=make_policy_set(),
    )
    d = result.to_dict()

    assert "decision" in d
    assert "triggered_rules" in d
    assert "blast_radius" in d
    assert "is_reversible" in d["blast_radius"]  # canonical SoftwareBlastRadius field
    assert "rich_explanation" in d
    assert "software_blast_radius" not in d  # removed — canonical shape is under "blast_radius"


def test_evaluation_result_blast_radius_reflects_action():
    # TRUST BOUNDARY: file inference reads observation.files_changed, never payload
    action = make_action(target_system="github")
    obs = ConnectorObservation(source="test", files_changed=("services/auth/main.py",))
    result = evaluate_action(
        action=action, policy_set=make_policy_set(), observation=obs,
        facts_source=CONNECTOR_OBSERVED,
    )

    assert "auth" in result.blast_radius.affected_systems


def test_orchestrator_returns_canonical_software_blast_radius():
    result = evaluate_action(action=make_action_dict(), policy_set=make_policy_set())
    assert isinstance(result.decision_result.blast_radius, SoftwareBlastRadius)


def test_evaluate_action_rejects_invalid_observation_input():
    with pytest.raises(EvaluationError, match="observation must be"):
        evaluate_action(
            action=make_action(),
            policy_set=make_policy_set(),
            observation="not-an-observation",  # type: ignore[arg-type]
        )


def test_decision_result_and_evaluation_result_share_blast_radius():
    result = evaluate_action(action=make_action_dict(), policy_set=make_policy_set())
    assert result.blast_radius is result.decision_result.blast_radius


def test_evaluation_result_explanation_has_narrative():
    result = evaluate_action(
        action=make_action(),
        policy_set=make_policy_set(),
    )

    assert result.explanation.narrative
    assert "ALLOW" in result.explanation.narrative


def test_evaluation_result_block_explanation_has_triggered_rule():
    policy = make_policy_set(hard_blocks=[make_rule(id="block-everything")])
    result = evaluate_action(action=make_action(), policy_set=policy)

    assert result.decision_result.decision == FinalDecision.BLOCK
    assert result.explanation.triggered_rule is not None
    assert result.explanation.triggered_rule.id == "block-everything"


def test_evaluate_action_updates_policy_stats_from_context():
    stats = PolicyEvaluationStats()
    context = EvaluationContext(policy_stats=stats)
    policy = make_policy_set(warn=[make_rule(id="warn-code-write")])

    result = evaluate_action(action=make_action(), policy_set=policy, context=context)

    assert result.decision_result.decision == FinalDecision.WARN
    assert stats.rules_evaluated == 1
    assert stats.matched_rules == 1
    assert stats.level_evaluated == "warn"


# ---------------------------------------------------------------------------
# facts_source provenance
# ---------------------------------------------------------------------------


def test_facts_source_defaults_to_unverified_input_and_serializes():
    # No observation + omitted facts_source → default unverified_input,
    # present in the serialized result.
    result = evaluate_action(action=make_action(), policy_set=make_policy_set())
    assert result.facts_source == UNVERIFIED_INPUT
    assert result.to_dict()["facts_source"] == UNVERIFIED_INPUT


def test_invalid_facts_source_raises_evaluation_error():
    with pytest.raises(EvaluationError, match="facts_source must be one of"):
        evaluate_action(
            action=make_action(),
            policy_set=make_policy_set(),
            facts_source="trusted_somehow",
        )


def test_observation_requires_connector_observed_provenance():
    # Observation + omitted facts_source → provenance must be explicit.
    obs = ConnectorObservation(source="test")
    with pytest.raises(EvaluationError, match="requires explicit facts_source"):
        evaluate_action(
            action=make_action(), policy_set=make_policy_set(), observation=obs
        )


def test_connector_observed_requires_observation():
    # No observation + connector_observed → provenance claim without evidence.
    with pytest.raises(EvaluationError, match="requires a connector observation"):
        evaluate_action(
            action=make_action(),
            policy_set=make_policy_set(),
            facts_source=CONNECTOR_OBSERVED,
        )


def test_unverified_evaluation_rejects_authoritative_observation():
    # Observation + unverified_input → contradictory: trusted facts would flow
    # into a result claiming none were used.
    obs = ConnectorObservation(source="test")
    with pytest.raises(EvaluationError, match="connector_observed"):
        evaluate_action(
            action=make_action(),
            policy_set=make_policy_set(),
            observation=obs,
            facts_source=UNVERIFIED_INPUT,
        )


# ---------------------------------------------------------------------------
# EvaluationResult / evaluate_action input validation (Task 4.7)
# ---------------------------------------------------------------------------


def test_evaluation_result_rejects_invalid_facts_source():
    """EvaluationResult.__post_init__ guards the provenance vocabulary directly."""
    import dataclasses

    result = evaluate_action(action=make_action(), policy_set=make_policy_set())
    with pytest.raises(EvaluationError, match="facts_source"):
        dataclasses.replace(result, facts_source="totally-bogus")


def test_evaluate_action_rejects_wrong_context_type():
    with pytest.raises(EvaluationError, match="EvaluationContext"):
        evaluate_action(
            action=make_action(),
            policy_set=make_policy_set(),
            context="not-a-context",  # type: ignore[arg-type]
        )
