"""Tests for the Voscus policy engine."""

import json
import re
from pathlib import Path

import pytest

from voscus.engine.action_schema import (
    Action,
    ActionContext,
    ActionPermissions,
    ActionReversibility,
)
from voscus.engine.policy_engine import (
    PolicyEvaluationResult,
    PolicyEvaluationStats,
    PolicyRule,
    PolicySet,
    PolicyValidationError,
    _eval_payload_contains_regex,
    evaluate_policy,
    load_policy_file,
    load_policy_yaml,
)
from voscus.engine.types import ActionType, ExecutionScope, PolicyDecision

DEFAULT_POLICY_PATH = Path("policies/default.yaml")


def _make_action(**overrides) -> Action:
    """Return a valid Action with optional field overrides."""
    defaults = {
        "agent_id": "test-agent",
        "action_type": "code_write",
        "execution_scope": "repository",
        "target_system": "github",
        "target_resource": "repo:org/project",
        "context": ActionContext(goal="Test", plan=None, environment="staging"),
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


def _make_policy_yaml(**overrides) -> str:
    """Return a minimal valid policy YAML string with optional field overrides."""
    fields = {
        "schema_version": "0.2.0",
        "policy_version": "2026.05.19",
        "name": "test-policy",
        "source": "test",
    }
    fields.update(overrides)
    lines = []
    for key, val in fields.items():
        lines.append(f'{key}: "{val}"')
    return "\n".join(lines) + "\n"


def _make_policy_set(**overrides) -> PolicySet:
    """Return a minimal PolicySet with optional overrides."""
    defaults = {
        "schema_version": "0.2.0",
        "policy_version": "2026.05.01",
        "name": "test-policy",
        "source": "test",
        "hard_blocks": [],
        "require_approval": [],
        "warn": [],
    }
    defaults.update(overrides)
    return PolicySet(**defaults)


def _make_rule(**overrides) -> PolicyRule:
    """Return a valid PolicyRule with optional overrides."""
    defaults = {
        "id": "test-rule",
        "conditions": {"action_type": "code_write"},
        "reason": "Test reason",
        "description": None,
    }
    defaults.update(overrides)
    return PolicyRule(**defaults)


# ---------------------------------------------------------------------------
# Loading — valid YAML
# ---------------------------------------------------------------------------


def test_load_valid_yaml_returns_policy_set():
    yaml_str = _make_policy_yaml()

    result = load_policy_yaml(yaml_str)

    assert isinstance(result, PolicySet)
    assert result.name == "test-policy"
    assert result.schema_version == "0.2.0"
    assert result.policy_version == "2026.05.19"
    assert result.source == "test"
    assert result.hard_blocks == ()
    assert result.require_approval == ()
    assert result.warn == ()


# ---------------------------------------------------------------------------
# Loading — invalid YAML syntax
# ---------------------------------------------------------------------------


def test_invalid_yaml_syntax_raises():
    with pytest.raises(PolicyValidationError, match="Invalid YAML"):
        load_policy_yaml("key: [unclosed")


def test_empty_policy_yaml_rejected():
    """An empty file parses to None and must fail with a clear mapping error."""
    with pytest.raises(PolicyValidationError, match="Policy must be a YAML mapping"):
        load_policy_yaml("")


def test_top_level_list_policy_rejected():
    """A well-formed YAML list (not a mapping) at the top level is rejected."""
    with pytest.raises(PolicyValidationError, match="Policy must be a YAML mapping"):
        load_policy_yaml("- rule-a\n- rule-b\n")


# ---------------------------------------------------------------------------
# Loading — missing required top-level fields
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("missing_field", ["schema_version", "policy_version", "name", "source"])
def test_missing_required_field_raises(missing_field):
    base = {
        "schema_version": "0.2.0",
        "policy_version": "2026.05.19",
        "name": "test-policy",
        "source": "test",
    }
    del base[missing_field]
    yaml_str = "\n".join(f'{k}: "{v}"' for k, v in base.items())

    with pytest.raises(PolicyValidationError, match=missing_field):
        load_policy_yaml(yaml_str)


# ---------------------------------------------------------------------------
# Loading — schema_version enforcement
# ---------------------------------------------------------------------------


def test_wrong_schema_version_raises():
    yaml_str = _make_policy_yaml(schema_version="0.1.0")

    with pytest.raises(PolicyValidationError, match="Unsupported policy schema_version"):
        load_policy_yaml(yaml_str)


def test_wrong_schema_version_error_mentions_versions():
    yaml_str = _make_policy_yaml(schema_version="9.9.9")

    with pytest.raises(PolicyValidationError, match="9.9.9"):
        load_policy_yaml(yaml_str)


def test_correct_schema_version_succeeds():
    yaml_str = _make_policy_yaml()  # uses "0.2.0" by default

    result = load_policy_yaml(yaml_str)

    assert result.schema_version == "0.2.0"


# ---------------------------------------------------------------------------
# Loading — unknown top-level key
# ---------------------------------------------------------------------------


def test_unknown_top_level_key_raises():
    yaml_str = _make_policy_yaml() + 'unexpected: "value"\n'

    with pytest.raises(PolicyValidationError, match="Unknown policy field"):
        load_policy_yaml(yaml_str)


# ---------------------------------------------------------------------------
# Loading — unknown rule key
# ---------------------------------------------------------------------------


def test_unknown_rule_key_raises():
    yaml_str = (
        _make_policy_yaml()
        + "warn:\n"
        + "  - id: rule-1\n"
        + "    conditions:\n"
        + "      action_type: data_access\n"
        + "    reason: test\n"
        + "    unknown_key: bad\n"
    )

    with pytest.raises(PolicyValidationError, match="unknown field"):
        load_policy_yaml(yaml_str)


# ---------------------------------------------------------------------------
# Loading — rule missing required fields
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("missing_field", ["id", "conditions", "reason"])
def test_rule_missing_required_field_raises(missing_field):
    rule_fields = {"id": "rule-1", "conditions": {"action_type": "data_access"}, "reason": "r"}
    del rule_fields[missing_field]
    lines = [_make_policy_yaml() + "warn:"]
    lines.append("  - " + "\n    ".join(f"{k}: {v}" for k, v in rule_fields.items()))
    yaml_str = "\n".join(lines) + "\n"

    with pytest.raises(PolicyValidationError, match="missing field"):
        load_policy_yaml(yaml_str)


# ---------------------------------------------------------------------------
# Loading — empty conditions dict
# ---------------------------------------------------------------------------


def test_empty_conditions_raises():
    yaml_str = (
        _make_policy_yaml()
        + "warn:\n"
        + "  - id: rule-1\n"
        + "    conditions: {}\n"
        + "    reason: test\n"
    )

    with pytest.raises(PolicyValidationError, match="must not be empty"):
        load_policy_yaml(yaml_str)


# ---------------------------------------------------------------------------
# Loading — duplicate rule ids (cross-level)
# ---------------------------------------------------------------------------


def test_duplicate_rule_ids_across_levels_raises():
    yaml_str = (
        _make_policy_yaml()
        + "warn:\n"
        + "  - id: same-id\n"
        + "    conditions:\n"
        + "      action_type: data_access\n"
        + "    reason: first\n"
        + "hard_blocks:\n"
        + "  - id: same-id\n"
        + "    conditions:\n"
        + "      action_type: data_mutate\n"
        + "    reason: second\n"
    )

    with pytest.raises(PolicyValidationError, match="Duplicate rule id"):
        load_policy_yaml(yaml_str)


# ---------------------------------------------------------------------------
# Loading — unsupported condition key
# ---------------------------------------------------------------------------


def test_unsupported_condition_key_raises():
    yaml_str = (
        _make_policy_yaml()
        + "warn:\n"
        + "  - id: rule-1\n"
        + "    conditions:\n"
        + "      unknown_field: value\n"
        + "    reason: test\n"
    )

    with pytest.raises(PolicyValidationError, match="unsupported condition field"):
        load_policy_yaml(yaml_str)


# ---------------------------------------------------------------------------
# Loading — null level key treated as empty list (pinned)
# ---------------------------------------------------------------------------


def test_null_level_key_treated_as_empty_list():
    yaml_str = _make_policy_yaml() + "hard_blocks: null\n"

    result = load_policy_yaml(yaml_str)

    assert result.hard_blocks == ()


def test_policy_set_rule_collections_are_immutable_tuples():
    yaml_str = (
        _make_policy_yaml()
        + "warn:\n"
        + "  - id: rule-1\n"
        + "    conditions:\n"
        + "      action_type: code_write\n"
        + "    reason: test\n"
    )

    result = load_policy_yaml(yaml_str)

    assert isinstance(result.warn, tuple)
    with pytest.raises(AttributeError):
        result.warn.append(_make_rule())  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# Condition matching — direct fields
# ---------------------------------------------------------------------------


def test_action_type_condition_matches():
    rule = _make_rule(conditions={"action_type": "data_mutate"})
    action = _make_action(action_type="data_mutate")
    policy = _make_policy_set(warn=[rule])

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.WARN
    assert "test-rule" in result.matched_rules


def test_action_type_condition_does_not_match():
    rule = _make_rule(conditions={"action_type": "data_mutate"})
    action = _make_action(action_type="code_write")
    policy = _make_policy_set(warn=[rule])

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.ALLOW


def test_execution_scope_condition_matches():
    rule = _make_rule(conditions={"execution_scope": "global"})
    action = _make_action(execution_scope="global")
    policy = _make_policy_set(warn=[rule])

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.WARN


def test_target_system_condition_matches():
    rule = _make_rule(conditions={"target_system": "banking"})
    action = _make_action(target_system="banking")
    policy = _make_policy_set(warn=[rule])

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.WARN


# ---------------------------------------------------------------------------
# Condition matching — payload dot-path
# ---------------------------------------------------------------------------


def test_payload_dot_path_match():
    rule = _make_rule(conditions={"payload.raw_action": "merge_pr"})
    action = _make_action(payload={"raw_action": "merge_pr"})
    policy = _make_policy_set(warn=[rule])

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.WARN


def test_payload_dot_path_missing_key_does_not_match():
    rule = _make_rule(conditions={"payload.raw_action": "merge_pr"})
    action = _make_action(payload={})
    policy = _make_policy_set(warn=[rule])

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.ALLOW


def test_nested_payload_dot_path_match():
    rule = _make_rule(conditions={"payload.metadata.env": "production"})
    action = _make_action(payload={"metadata": {"env": "production"}})
    policy = _make_policy_set(warn=[rule])

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.WARN


# ---------------------------------------------------------------------------
# Decisions — correct outcomes
# ---------------------------------------------------------------------------


def test_hard_block_returns_block():
    rule = _make_rule(id="block-it", conditions={"action_type": "code_write"})
    policy = _make_policy_set(hard_blocks=[rule])

    result = evaluate_policy(_make_action(), policy)

    assert result.decision == PolicyDecision.BLOCK
    assert result.level == "hard_blocks"


def test_require_approval_returns_escalate():
    rule = _make_rule(id="approve-it", conditions={"action_type": "code_write"})
    policy = _make_policy_set(require_approval=[rule])

    result = evaluate_policy(_make_action(), policy)

    assert result.decision == PolicyDecision.ESCALATE
    assert result.level == "require_approval"


def test_warn_returns_warn():
    rule = _make_rule(id="warn-it", conditions={"action_type": "code_write"})
    policy = _make_policy_set(warn=[rule])

    result = evaluate_policy(_make_action(), policy)

    assert result.decision == PolicyDecision.WARN
    assert result.level == "warn"


def test_no_match_returns_allow():
    rule = _make_rule(conditions={"action_type": "data_mutate"})
    policy = _make_policy_set(warn=[rule])

    result = evaluate_policy(_make_action(action_type="code_write"), policy)

    assert result.decision == PolicyDecision.ALLOW
    assert result.level is None
    assert result.matched_rules == ()


# ---------------------------------------------------------------------------
# Priority — strongest level wins
# ---------------------------------------------------------------------------


def test_hard_block_beats_approval_and_warn():
    block_rule = _make_rule(id="block-rule", conditions={"action_type": "code_write"})
    approval_rule = _make_rule(id="approval-rule", conditions={"action_type": "code_write"})
    warn_rule = _make_rule(id="warn-rule", conditions={"action_type": "code_write"})
    policy = _make_policy_set(
        hard_blocks=[block_rule],
        require_approval=[approval_rule],
        warn=[warn_rule],
    )

    result = evaluate_policy(_make_action(), policy)

    assert result.decision == PolicyDecision.BLOCK
    assert result.matched_rules == ("block-rule",)


def test_approval_beats_warn():
    approval_rule = _make_rule(id="approval-rule", conditions={"action_type": "code_write"})
    warn_rule = _make_rule(id="warn-rule", conditions={"action_type": "code_write"})
    policy = _make_policy_set(require_approval=[approval_rule], warn=[warn_rule])

    result = evaluate_policy(_make_action(), policy)

    assert result.decision == PolicyDecision.ESCALATE
    assert result.matched_rules == ("approval-rule",)


# ---------------------------------------------------------------------------
# Determinism — matched rules sorted by id
# ---------------------------------------------------------------------------


def test_multiple_matching_rules_sorted_by_id():
    rule_z = _make_rule(id="z-rule", conditions={"action_type": "code_write"}, reason="Z")
    rule_a = _make_rule(id="a-rule", conditions={"action_type": "code_write"}, reason="A")
    policy = _make_policy_set(warn=[rule_z, rule_a])

    result = evaluate_policy(_make_action(), policy)

    assert result.matched_rules == ("a-rule", "z-rule")
    assert result.reasons == ("A", "Z")


# ---------------------------------------------------------------------------
# Result structure
# ---------------------------------------------------------------------------


def test_to_dict_is_json_serializable():
    policy = _make_policy_set(warn=[_make_rule(conditions={"action_type": "code_write"})])

    result = evaluate_policy(_make_action(), policy)

    serialized = result.to_dict()
    json.dumps(serialized)


def test_to_dict_contains_policy_name_and_version():
    policy = _make_policy_set(
        name="my-policy",
        policy_version="2026.01.01",
        warn=[_make_rule(conditions={"action_type": "code_write"})],
    )

    result = evaluate_policy(_make_action(), policy)
    d = result.to_dict()

    assert d["policy_name"] == "my-policy"
    assert d["policy_version"] == "2026.01.01"


def test_allow_result_carries_policy_name_and_version():
    policy = _make_policy_set(name="empty-policy", policy_version="0.0.1")

    result = evaluate_policy(_make_action(), policy)

    assert result.decision == PolicyDecision.ALLOW
    assert result.policy_name == "empty-policy"
    assert result.policy_version == "0.0.1"


def test_matched_count_equals_len_of_matched_ids():
    rule_a = _make_rule(id="a", conditions={"action_type": "code_write"}, reason="A")
    rule_b = _make_rule(id="b", conditions={"action_type": "code_write"}, reason="B")
    policy = _make_policy_set(warn=[rule_a, rule_b])

    result = evaluate_policy(_make_action(), policy)

    assert result.matched_count == len(result.matched_rules) == 2


# ---------------------------------------------------------------------------
# Default policy file
# ---------------------------------------------------------------------------


def test_default_yaml_loads_successfully():
    policy = load_policy_file(DEFAULT_POLICY_PATH)

    assert isinstance(policy, PolicySet)
    assert policy.name == "default-policy"


def test_default_policy_has_at_least_two_rules_per_level():
    policy = load_policy_file(DEFAULT_POLICY_PATH)

    assert len(policy.hard_blocks) >= 2
    assert len(policy.require_approval) >= 2
    assert len(policy.warn) >= 2


# ── payload_contains_regex unit tests ────────────────────────────────────────


def test_payload_scan_string_length_cap_fails_closed_and_records_stop_reason():
    from voscus.engine.policy_engine import MAX_PAYLOAD_SCAN_STRING_LENGTH
    oversized = "x" * (MAX_PAYLOAD_SCAN_STRING_LENGTH + 1)
    stats = PolicyEvaluationStats()
    result = _eval_payload_contains_regex({"field": oversized}, re.compile("secret"), stats)
    assert result is True               # fail closed
    assert stats.payload_scan_stop_reason == "string_length"


def test_payload_contains_regex_node_limit_fails_closed():
    payload = {f"k{i}": "safe" for i in range(10_001)}
    stats = PolicyEvaluationStats()
    result = _eval_payload_contains_regex(payload, re.compile("secret"), stats)
    assert result is True
    assert stats.payload_scan_stop_reason == "node_limit"


def test_payload_contains_regex_depth_limit_fails_closed():
    payload: dict = {}
    node = payload
    for _ in range(11):
        node["child"] = {}
        node = node["child"]
    node["leaf"] = "safe"
    stats = PolicyEvaluationStats()
    result = _eval_payload_contains_regex(payload, re.compile("secret"), stats)
    assert result is True
    assert stats.payload_scan_stop_reason == "depth_limit"


def test_payload_contains_regex_real_match_has_no_stop_reason():
    payload = {"key": "my_secret_value"}
    stats = PolicyEvaluationStats()
    result = _eval_payload_contains_regex(payload, re.compile("secret"), stats)
    assert result is True
    assert stats.payload_scan_stop_reason is None


def test_payload_scan_completes_normally_no_stop_reason():
    stats = PolicyEvaluationStats()
    result = _eval_payload_contains_regex({"key": "safe"}, re.compile("secret"), stats)
    assert result is False
    assert stats.payload_scan_stop_reason is None


def test_payload_contains_regex_matches_dict_key():
    """F-10: a prohibited token placed as a dict KEY must match, not just values."""
    stats = PolicyEvaluationStats()
    result = _eval_payload_contains_regex(
        {"AKIAIOSFODNN7EXAMPLE": "ok"}, re.compile(r"AKIA[0-9A-Z]{16}"), stats
    )
    assert result is True
    assert stats.payload_scan_stop_reason is None


def test_payload_contains_regex_matches_nested_dict_key():
    """Key scanning applies at every nesting level."""
    stats = PolicyEvaluationStats()
    result = _eval_payload_contains_regex(
        {"outer": {"SECRET_KEY": "value"}}, re.compile("SECRET_KEY"), stats
    )
    assert result is True
    assert stats.payload_scan_stop_reason is None


def test_payload_node_limit_before_secret_reports_node_limit():
    # Secret is appended after the node limit has already been exceeded during traversal.
    payload = {f"k{i}": "safe" for i in range(10_001)}
    payload["actual_secret"] = "my_secret"
    stats = PolicyEvaluationStats()
    result = _eval_payload_contains_regex(payload, re.compile("secret"), stats)
    assert result is True
    assert stats.payload_scan_stop_reason == "node_limit"


def test_policy_evaluation_result_serializes_payload_scan_stop_reason():
    from datetime import datetime, timezone
    r = PolicyEvaluationResult(
        decision=PolicyDecision.BLOCK,
        matched_rules=("rule-1",),
        reasons=("matched",),
        level="hard_blocks",
        policy_name="test",
        policy_version="1.0",
        matched_count=1,
        evaluated_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        payload_scan_stop_reason="node_limit",
    )
    assert r.to_dict()["payload_scan_stop_reason"] == "node_limit"


def test_policy_evaluation_result_to_dict_none_stop_reason():
    from datetime import datetime, timezone
    r = PolicyEvaluationResult(
        decision=PolicyDecision.ALLOW,
        matched_rules=(),
        reasons=(),
        level=None,
        policy_name="test",
        policy_version="1.0",
        matched_count=0,
        evaluated_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    d = r.to_dict()
    assert "payload_scan_stop_reason" in d


# ---------------------------------------------------------------------------
# Section L — Decision Contract (Group B)
# ---------------------------------------------------------------------------


def _make_result(**overrides):
    from datetime import datetime, timezone
    kwargs = dict(
        decision=PolicyDecision.BLOCK,
        matched_rules=("rule-a", "rule-b"),
        reasons=("matched rule-a",),
        level="hard_blocks",
        policy_name="test-policy",
        policy_version="2026.06.09",
        matched_count=1,
        evaluated_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    kwargs.update(overrides)
    return PolicyEvaluationResult(**kwargs)


def test_policy_evaluation_result_serializes_matched_rules():
    d = _make_result().to_dict()
    assert "matched_rules" in d
    assert d["matched_rules"] == ["rule-a", "rule-b"]


def test_policy_evaluation_result_does_not_serialize_matched_policy_ids():
    d = _make_result().to_dict()
    assert "matched_policy_ids" not in d


def test_policy_evaluation_result_includes_evaluated_at():
    d = _make_result().to_dict()
    assert "evaluated_at" in d
    assert d["evaluated_at"] == "2026-01-01T00:00:00+00:00"
    assert d["payload_scan_stop_reason"] is None


# ---------------------------------------------------------------------------
# Default policy coverage for high-risk action types
# ---------------------------------------------------------------------------


def test_default_policy_covers_permission_grant():
    """default.yaml must escalate or block permission_grant in production scope."""
    policy = load_policy_file(DEFAULT_POLICY_PATH)
    action = _make_action(action_type="permission_grant", execution_scope="production")
    result = evaluate_policy(action, policy)
    assert result.decision in {PolicyDecision.BLOCK, PolicyDecision.ESCALATE}


def test_default_policy_covers_destructive_data_mutate():
    """default.yaml must escalate or block data_mutate in production scope."""
    policy = load_policy_file(DEFAULT_POLICY_PATH)
    action = _make_action(action_type="data_mutate", execution_scope="production")
    result = evaluate_policy(action, policy)
    assert result.decision in {PolicyDecision.BLOCK, PolicyDecision.ESCALATE}
