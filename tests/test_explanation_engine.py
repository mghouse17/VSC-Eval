"""Tests for TriggeredRule, Explanation, and build_explanation."""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError

import pytest

from tests.factories import make_action, make_blast_radius, make_risk_score
from voscus.engine.decision_engine import BlastRadius, DecisionResult
from voscus.engine.explanation_engine import (
    EXPLANATION_VERSION,
    Explanation,
    ExplanationError,
    TriggeredRule,
    build_explanation,
)
from voscus.engine.types import FinalDecision, PolicyDecision

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_decision_result(
    decision: FinalDecision = FinalDecision.ALLOW,
    triggered_rules: list[str] | None = None,
    policy_decision: PolicyDecision = PolicyDecision.ALLOW,
    risk_threshold_triggered: str | None = None,
) -> DecisionResult:
    if triggered_rules is None:
        triggered_rules = []
    return DecisionResult(
        decision=decision,
        triggered_rules=triggered_rules,
        risk_scores=make_risk_score(),
        blast_radius=make_blast_radius(),
        explanation="test explanation",
        policy_decision=policy_decision,
        risk_threshold_triggered=risk_threshold_triggered,
        policy_version="2026.06.09",
    )


def _make_sbr(**overrides):
    from voscus.engine.blast_radius import SoftwareBlastRadius

    defaults = dict(
        scope="local",
        affected_systems=["github"],
        affected_users=0,
        is_reversible=True,
        recovery_difficulty="trivial",
        recovery_time_minutes=5,
        human_summary="This action affects 1 system(s): github. Scope is local.",
    )
    defaults.update(overrides)
    return SoftwareBlastRadius(**defaults)


def _make_triggered_rule(**overrides) -> TriggeredRule:
    defaults = dict(id="rule-001", name="Test Rule", severity="medium")
    defaults.update(overrides)
    return TriggeredRule(**defaults)


# ---------------------------------------------------------------------------
# A — TriggeredRule construction
# ---------------------------------------------------------------------------


def test_triggered_rule_valid_with_name():
    rule = TriggeredRule(id="rule-001", name="Secrets Exposure", severity="high")
    assert rule.id == "rule-001"
    assert rule.name == "Secrets Exposure"
    assert rule.severity == "high"


def test_triggered_rule_name_none_coerced_to_id():
    rule = TriggeredRule(id="rule-001", name=None, severity="medium")
    assert rule.name == "rule-001"


def test_triggered_rule_empty_id_raises():
    with pytest.raises(ExplanationError, match="id"):
        TriggeredRule(id="  ", name=None, severity="medium")


def test_triggered_rule_empty_name_raises():
    with pytest.raises(ExplanationError, match="name"):
        TriggeredRule(id="rule-001", name="   ", severity="medium")


def test_triggered_rule_invalid_severity_raises():
    with pytest.raises(ExplanationError, match="severity"):
        TriggeredRule(id="rule-001", name=None, severity="super_critical")


def test_triggered_rule_is_frozen():
    rule = _make_triggered_rule()
    with pytest.raises(FrozenInstanceError):
        rule.id = "other"  # type: ignore[misc]


# ---------------------------------------------------------------------------
# B — TriggeredRule serialization
# ---------------------------------------------------------------------------


def test_triggered_rule_to_dict_round_trip():
    rule = _make_triggered_rule()
    assert TriggeredRule.from_dict(rule.to_dict()) == rule


def test_triggered_rule_to_json_round_trip():
    rule = _make_triggered_rule()
    assert TriggeredRule.from_json(rule.to_json()) == rule


def test_triggered_rule_from_dict_absent_name_coerced():
    d = {"id": "rule-007", "severity": "high"}
    rule = TriggeredRule.from_dict(d)
    assert rule.name == "rule-007"


def test_triggered_rule_from_dict_unknown_key_raises():
    d = {"id": "rule-001", "severity": "medium", "extra": "oops"}
    with pytest.raises(ExplanationError):
        TriggeredRule.from_dict(d)


# ---------------------------------------------------------------------------
# C — Explanation construction
# ---------------------------------------------------------------------------


def _base_explanation_fields(**overrides):
    defaults = dict(
        triggered_rule=_make_triggered_rule(),
        relevance="Rule matched.",
        blast_radius_summary="Scope is local.",
        recommended_action="Proceed with the action.",
        narrative="Agent is modifying repo:org/project. This action is within current policy.",
    )
    defaults.update(overrides)
    return defaults


def test_explanation_valid_with_triggered_rule():
    exp = Explanation(**_base_explanation_fields())
    assert exp.triggered_rule is not None
    assert exp.version == EXPLANATION_VERSION
    assert exp.source == "template"


def test_explanation_valid_with_no_triggered_rule():
    exp = Explanation(**_base_explanation_fields(triggered_rule=None))
    assert exp.triggered_rule is None


def test_explanation_empty_relevance_raises():
    with pytest.raises(ExplanationError, match="relevance"):
        Explanation(**_base_explanation_fields(relevance=""))


def test_explanation_empty_narrative_raises():
    with pytest.raises(ExplanationError, match="narrative"):
        Explanation(**_base_explanation_fields(narrative="   "))


def test_explanation_is_frozen():
    exp = Explanation(**_base_explanation_fields())
    with pytest.raises(FrozenInstanceError):
        exp.relevance = "changed"  # type: ignore[misc]


# ---------------------------------------------------------------------------
# D — Explanation serialization
# ---------------------------------------------------------------------------


def test_explanation_to_dict_is_json_serializable():
    exp = Explanation(**_base_explanation_fields())
    d = exp.to_dict()
    dumped = json.dumps(d)
    assert isinstance(dumped, str)
    assert "version" in d
    assert "source" in d


def test_explanation_from_dict_round_trip_with_rule():
    exp = Explanation(**_base_explanation_fields())
    assert Explanation.from_dict(exp.to_dict()) == exp


def test_explanation_from_dict_round_trip_no_rule():
    exp = Explanation(**_base_explanation_fields(triggered_rule=None))
    assert Explanation.from_dict(exp.to_dict()) == exp


def test_explanation_from_dict_missing_required_key_raises():
    d = Explanation(**_base_explanation_fields()).to_dict()
    del d["relevance"]
    with pytest.raises(ExplanationError):
        Explanation.from_dict(d)


def test_explanation_from_dict_unknown_key_raises():
    d = Explanation(**_base_explanation_fields()).to_dict()
    d["unknown"] = "oops"
    with pytest.raises(ExplanationError):
        Explanation.from_dict(d)


def test_explanation_from_dict_version_mismatch_raises():
    d = Explanation(**_base_explanation_fields()).to_dict()
    d["version"] = "2.0"
    with pytest.raises(ExplanationError, match="version"):
        Explanation.from_dict(d)


def test_explanation_constructor_accepts_future_version():
    exp = Explanation(**_base_explanation_fields(version="2.0"))
    assert exp.version == "2.0"


def test_explanation_constructor_rejects_invalid_source():
    with pytest.raises(ExplanationError, match="source"):
        Explanation(**_base_explanation_fields(source="llm"))


# ---------------------------------------------------------------------------
# E — build_explanation decisions
# ---------------------------------------------------------------------------


def test_build_explanation_block_recommended_action():
    action = make_action()
    dr = _make_decision_result(
        decision=FinalDecision.BLOCK,
        triggered_rules=["rule-001"],
        policy_decision=PolicyDecision.BLOCK,
    )
    exp = build_explanation(action, dr, _make_sbr())
    assert exp.recommended_action == "Do not proceed until the policy violation is resolved."
    assert "BLOCK" in exp.narrative


def test_build_explanation_require_approval_recommended_action():
    action = make_action()
    dr = _make_decision_result(
        decision=FinalDecision.ESCALATE,
        triggered_rules=["rule-002"],
        policy_decision=PolicyDecision.ESCALATE,
    )
    exp = build_explanation(action, dr, _make_sbr())
    assert exp.recommended_action == "Submit this action for human review before proceeding."
    assert "ESCALATE" in exp.narrative


def test_build_explanation_warn_recommended_action():
    action = make_action()
    dr = _make_decision_result(
        decision=FinalDecision.WARN,
        triggered_rules=["rule-003"],
        policy_decision=PolicyDecision.WARN,
    )
    exp = build_explanation(action, dr, _make_sbr())
    assert exp.recommended_action == "Proceed carefully and review the warning context."
    assert "WARN" in exp.narrative


def test_build_explanation_allow_no_triggered_rule():
    action = make_action()
    dr = _make_decision_result(decision=FinalDecision.ALLOW)
    exp = build_explanation(action, dr, _make_sbr())
    assert exp.triggered_rule is None
    assert exp.recommended_action == "Proceed with the action."


# ---------------------------------------------------------------------------
# F — Narrative snapshot (golden) tests
# ---------------------------------------------------------------------------


def test_narrative_golden_block():
    action = make_action()
    dr = _make_decision_result(
        decision=FinalDecision.BLOCK,
        triggered_rules=["rule-001"],
        policy_decision=PolicyDecision.BLOCK,
    )
    exp = build_explanation(action, dr, _make_sbr())
    assert exp.narrative == (
        "Agent is modifying repo:org/project. "
        "This action creates unacceptable risk. "
        "Decision: BLOCK. "
        "Therefore: Do not proceed until the policy violation is resolved."
    )


def test_narrative_golden_require_approval():
    action = make_action()
    dr = _make_decision_result(
        decision=FinalDecision.ESCALATE,
        triggered_rules=["rule-002"],
        policy_decision=PolicyDecision.ESCALATE,
    )
    exp = build_explanation(action, dr, _make_sbr())
    assert exp.narrative == (
        "Agent is modifying repo:org/project. "
        "This action requires human approval. "
        "Decision: ESCALATE. "
        "Therefore: Submit this action for human review before proceeding."
    )


def test_narrative_golden_warn():
    action = make_action()
    dr = _make_decision_result(
        decision=FinalDecision.WARN,
        triggered_rules=["rule-003"],
        policy_decision=PolicyDecision.WARN,
    )
    exp = build_explanation(action, dr, _make_sbr())
    assert exp.narrative == (
        "Agent is modifying repo:org/project. "
        "This action may require attention. "
        "Decision: WARN. "
        "Therefore: Proceed carefully and review the warning context."
    )


def test_narrative_golden_allow():
    action = make_action()
    dr = _make_decision_result(decision=FinalDecision.ALLOW)
    exp = build_explanation(action, dr, _make_sbr())
    assert exp.narrative == (
        "Agent is modifying repo:org/project. "
        "This action is within current policy and risk bounds. "
        "Decision: ALLOW. "
        "Therefore: Proceed with the action."
    )


def test_narrative_golden_no_rule_warn():
    """Risk-triggered WARN with no policy rule — real path in governance engine."""
    action = make_action()
    dr = _make_decision_result(
        decision=FinalDecision.WARN,
        triggered_rules=[],
        policy_decision=PolicyDecision.ALLOW,
        risk_threshold_triggered="medium_risk",
    )
    exp = build_explanation(action, dr, _make_sbr())
    assert exp.triggered_rule is None
    assert "No policy rule directly triggered" in exp.relevance
    assert "Decision: WARN" in exp.narrative
    assert exp.recommended_action == "Proceed carefully and review the warning context."


# ---------------------------------------------------------------------------
# G — Verb phrase mapping
# ---------------------------------------------------------------------------


def test_verb_phrase_code_write():
    action = make_action(action_type="code_write")
    dr = _make_decision_result()
    exp = build_explanation(action, dr, _make_sbr())
    assert "Agent is modifying" in exp.narrative


def test_verb_phrase_data_access():
    action = make_action(action_type="data_access")
    dr = _make_decision_result()
    exp = build_explanation(action, dr, _make_sbr())
    assert "Agent is accessing" in exp.narrative


def test_verb_phrase_permission_grant():
    action = make_action(action_type="permission_grant")
    dr = _make_decision_result()
    exp = build_explanation(action, dr, _make_sbr())
    assert "Agent is granting access to" in exp.narrative
    assert "granting access toing" not in exp.narrative


def test_verb_phrase_governance_decision():
    action = make_action(action_type="governance_decision")
    dr = _make_decision_result()
    exp = build_explanation(action, dr, _make_sbr())
    assert "Agent is deciding on" in exp.narrative


def test_verb_phrase_unknown_action_type():
    action = make_action(action_type="code_write")
    dr = _make_decision_result()
    from voscus.engine.explanation_engine import _build_narrative

    narrative = _build_narrative("unknown_op", "some-resource", FinalDecision.ALLOW)
    assert "Agent is performing action on" in narrative


# ---------------------------------------------------------------------------
# H — Blast radius summary
# ---------------------------------------------------------------------------


def test_blast_radius_summary_uses_software_blast_radius_human_summary():
    sbr = _make_sbr(human_summary="Custom summary text from SoftwareBlastRadius.")
    action = make_action()
    dr = _make_decision_result()
    exp = build_explanation(action, dr, sbr)
    assert exp.blast_radius_summary == "Custom summary text from SoftwareBlastRadius."


def test_blast_radius_summary_fallback_for_blast_radius():
    br = BlastRadius(
        affected_systems=["auth", "payments"],
        affected_resources=["repo:org/project"],
        scope="repository",
        reversible=True,
        estimated_users_affected=50,
    )
    action = make_action()
    dr = _make_decision_result()
    exp = build_explanation(action, dr, br)
    assert "repository" in exp.blast_radius_summary
    assert "auth" in exp.blast_radius_summary


def test_blast_radius_summary_fallback_none_users():
    br = BlastRadius(
        affected_systems=["svc"],
        affected_resources=["res"],
        scope="team",
        reversible=True,
        estimated_users_affected=None,
    )
    action = make_action()
    dr = _make_decision_result()
    exp = build_explanation(action, dr, br)
    assert "unknown" in exp.blast_radius_summary


# ---------------------------------------------------------------------------
# I — Triggered rule / fallback
# ---------------------------------------------------------------------------


def test_caller_supplied_rule_used_directly():
    rule = _make_triggered_rule(id="caller-rule", severity="critical")
    action = make_action()
    dr = _make_decision_result(
        decision=FinalDecision.BLOCK,
        triggered_rules=["other-rule"],
        policy_decision=PolicyDecision.BLOCK,
    )
    exp = build_explanation(action, dr, _make_sbr(), triggered_rule=rule)
    assert exp.triggered_rule == rule
    assert exp.triggered_rule.id == "caller-rule"


def test_fallback_uses_first_triggered_rule_id():
    action = make_action()
    dr = _make_decision_result(
        decision=FinalDecision.BLOCK,
        triggered_rules=["rule-first", "rule-second"],
        policy_decision=PolicyDecision.BLOCK,
    )
    exp = build_explanation(action, dr, _make_sbr())
    assert exp.triggered_rule is not None
    assert exp.triggered_rule.id == "rule-first"


def test_fallback_severity_block_is_critical():
    action = make_action()
    dr = _make_decision_result(
        decision=FinalDecision.BLOCK,
        triggered_rules=["rule-001"],
        policy_decision=PolicyDecision.BLOCK,
    )
    exp = build_explanation(action, dr, _make_sbr())
    assert exp.triggered_rule is not None
    assert exp.triggered_rule.severity == "critical"


def test_fallback_severity_warn_is_medium():
    action = make_action()
    dr = _make_decision_result(
        decision=FinalDecision.WARN,
        triggered_rules=["rule-001"],
        policy_decision=PolicyDecision.WARN,
    )
    exp = build_explanation(action, dr, _make_sbr())
    assert exp.triggered_rule is not None
    assert exp.triggered_rule.severity == "medium"


def test_allow_empty_triggered_rules_gives_none():
    action = make_action()
    dr = _make_decision_result(decision=FinalDecision.ALLOW, triggered_rules=[])
    exp = build_explanation(action, dr, _make_sbr())
    assert exp.triggered_rule is None


# ---------------------------------------------------------------------------
# J — Edge cases and invalid inputs
# ---------------------------------------------------------------------------


def test_long_target_resource_truncated():
    long_resource = "r" * 120
    action = make_action(target_resource=long_resource)
    dr = _make_decision_result()
    exp = build_explanation(action, dr, _make_sbr())
    assert "..." in exp.narrative
    assert len(long_resource[:100]) <= 100


def test_empty_target_resource_fallback():
    from voscus.engine.explanation_engine import _build_narrative

    narrative = _build_narrative("code_write", "   ", FinalDecision.ALLOW)
    assert "the target resource" in narrative


def test_invalid_action_type_raises():
    dr = _make_decision_result()
    with pytest.raises(ExplanationError, match="action"):
        build_explanation({"action_type": "code_write"}, dr, _make_sbr())  # type: ignore[arg-type]


def test_invalid_decision_result_type_raises():
    action = make_action()
    with pytest.raises(ExplanationError, match="decision_result"):
        build_explanation(action, {"decision": "ALLOW"}, _make_sbr())  # type: ignore[arg-type]


def test_invalid_blast_radius_type_raises():
    action = make_action()
    dr = _make_decision_result()
    with pytest.raises(ExplanationError, match="blast_radius"):
        build_explanation(action, dr, {"scope": "local"})  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# K — Relevance text
# ---------------------------------------------------------------------------


def test_relevance_with_rule_contains_id_and_severity():
    action = make_action()
    dr = _make_decision_result(
        decision=FinalDecision.BLOCK,
        triggered_rules=["rule-001"],
        policy_decision=PolicyDecision.BLOCK,
    )
    exp = build_explanation(action, dr, _make_sbr())
    assert "rule-001" in exp.relevance
    assert "critical" in exp.relevance
    assert "matched" in exp.relevance


def test_relevance_no_rule_contains_no_policy_text():
    action = make_action()
    dr = _make_decision_result(decision=FinalDecision.ALLOW)
    exp = build_explanation(action, dr, _make_sbr())
    assert "No policy rule directly triggered" in exp.relevance
    assert "risk assessment" in exp.relevance


def test_explanation_error_is_value_error():
    assert issubclass(ExplanationError, ValueError)
