"""Tests for policy validation — regex conditions, path validation, collection rejection."""

from pathlib import Path

import pytest

from voscus.engine.action_schema import (
    Action,
    ActionContext,
    ActionPermissions,
    ActionReversibility,
)
from voscus.engine.policy_engine import (
    MAX_REGEX_CONDITIONS_PER_RULE,
    MAX_REGEX_GROUPS,
    MAX_REGEX_PATTERN_LENGTH,
    PolicyEvaluationResult,
    PolicyRule,
    PolicySet,
    PolicyValidationError,
    evaluate_policy,
    load_policy_file,
    load_policy_yaml,
)
from voscus.engine.types import PolicyDecision

EXAMPLES_POLICY_PATH = Path("policies/examples.yaml")


def _make_action(**overrides) -> Action:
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


def _make_policy_yaml(extra: str = "") -> str:
    base = (
        'schema_version: "0.2.0"\n'
        'policy_version: "2026.05.20"\n'
        'name: "test-policy"\n'
        'source: "test"\n'
    )
    return base + extra


def _make_policy_set(**overrides) -> PolicySet:
    defaults = {
        "schema_version": "0.2.0",
        "policy_version": "2026.05.20",
        "name": "test-policy",
        "source": "test",
        "hard_blocks": [],
        "require_approval": [],
        "warn": [],
    }
    defaults.update(overrides)
    return PolicySet(**defaults)


def _make_rule(**overrides) -> PolicyRule:
    defaults = {
        "id": "test-rule",
        "conditions": {"action_type": "code_write"},
        "reason": "Test reason",
        "description": None,
    }
    defaults.update(overrides)
    return PolicyRule(**defaults)


# ---------------------------------------------------------------------------
# Examples policy file
# ---------------------------------------------------------------------------


def test_examples_policy_loads_successfully():
    policy = load_policy_file(EXAMPLES_POLICY_PATH)

    assert policy.name == "examples-policy"
    assert len(policy.hard_blocks) >= 1
    assert len(policy.require_approval) >= 2
    assert len(policy.warn) >= 2


# ---------------------------------------------------------------------------
# Valid regex condition loads
# ---------------------------------------------------------------------------


def test_valid_regex_condition_loads():
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: rule-1\n"
        "    conditions:\n"
        '      target_resource_regex: "^repo:org/.*$"\n'
        '    reason: "test"\n'
    )

    policy = load_policy_yaml(yaml_str)

    assert len(policy.warn) == 1
    assert "target_resource_regex" in policy.warn[0].regex_conditions


# ---------------------------------------------------------------------------
# Regex validation errors
# ---------------------------------------------------------------------------


def test_invalid_regex_pattern_raises():
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: rule-1\n"
        "    conditions:\n"
        '      target_resource_regex: "[unclosed"\n'
        '    reason: "test"\n'
    )

    with pytest.raises(PolicyValidationError, match="invalid regex pattern"):
        load_policy_yaml(yaml_str)


def test_regex_pattern_too_long_raises():
    long_pattern = "a" * (MAX_REGEX_PATTERN_LENGTH + 1)
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: rule-1\n"
        "    conditions:\n"
        f'      target_resource_regex: "{long_pattern}"\n'
        '    reason: "test"\n'
    )

    with pytest.raises(PolicyValidationError, match="exceeds maximum length"):
        load_policy_yaml(yaml_str)


def test_regex_too_many_groups_raises():
    # Build a pattern with MAX_REGEX_GROUPS + 1 groups
    groups = "(" * (MAX_REGEX_GROUPS + 1) + "a" + ")" * (MAX_REGEX_GROUPS + 1)
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: rule-1\n"
        "    conditions:\n"
        f'      target_resource_regex: "{groups}"\n'
        '    reason: "test"\n'
    )

    with pytest.raises(PolicyValidationError, match="exceeds maximum group count"):
        load_policy_yaml(yaml_str)


def test_too_many_regex_conditions_raises():
    # Build MAX_REGEX_CONDITIONS_PER_RULE + 1 payload regex conditions
    cond_lines = "\n".join(
        f'      payload.field{i}_regex: "^val{i}$"'
        for i in range(MAX_REGEX_CONDITIONS_PER_RULE + 1)
    )
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: rule-1\n"
        "    conditions:\n"
        f"{cond_lines}\n"
        '    reason: "test"\n'
    )

    with pytest.raises(PolicyValidationError, match="exceeds maximum"):
        load_policy_yaml(yaml_str)


def test_regex_condition_value_must_be_string():
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: rule-1\n"
        "    conditions:\n"
        "      target_resource_regex: 42\n"
        '    reason: "test"\n'
    )

    with pytest.raises(PolicyValidationError, match="must be a non-empty string"):
        load_policy_yaml(yaml_str)


def test_empty_regex_condition_value_raises():
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: rule-1\n"
        "    conditions:\n"
        '      target_resource_regex: ""\n'
        '    reason: "test"\n'
    )

    with pytest.raises(PolicyValidationError, match="must be a non-empty string"):
        load_policy_yaml(yaml_str)


# ---------------------------------------------------------------------------
# Blocked regex fields
# ---------------------------------------------------------------------------


def test_action_type_regex_is_rejected():
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: rule-1\n"
        "    conditions:\n"
        '      action_type_regex: "^data_.*$"\n'
        '    reason: "test"\n'
    )

    with pytest.raises(PolicyValidationError, match="unsupported condition field"):
        load_policy_yaml(yaml_str)


def test_execution_scope_regex_is_rejected():
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: rule-1\n"
        "    conditions:\n"
        '      execution_scope_regex: "^prod.*$"\n'
        '    reason: "test"\n'
    )

    with pytest.raises(PolicyValidationError, match="unsupported condition field"):
        load_policy_yaml(yaml_str)


def test_unsupported_non_payload_regex_key_raises():
    """context.goal_regex is not a supported regex field — only direct fields and payload.<path>."""
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: rule-1\n"
        "    conditions:\n"
        '      context.goal_regex: "^Deploy.*$"\n'
        '    reason: "test"\n'
    )

    with pytest.raises(PolicyValidationError, match="unsupported condition field"):
        load_policy_yaml(yaml_str)


# ---------------------------------------------------------------------------
# Regex evaluation — matches and non-matches
# ---------------------------------------------------------------------------


def test_target_resource_regex_matches():
    rule = _make_rule(
        id="regex-rule",
        conditions={},
        regex_conditions={"target_resource_regex": __import__("re").compile(r"^repo:infra/")},
    )
    action = _make_action(target_resource="repo:infra/platform")
    policy = _make_policy_set(warn=[rule])

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.WARN


def test_target_resource_regex_no_match():
    rule = _make_rule(
        id="regex-rule",
        conditions={},
        regex_conditions={"target_resource_regex": __import__("re").compile(r"^repo:infra/")},
    )
    action = _make_action(target_resource="repo:app/backend")
    policy = _make_policy_set(warn=[rule])

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.ALLOW


def test_agent_id_regex_matches():
    rule = _make_rule(
        id="agent-regex-rule",
        conditions={},
        regex_conditions={"agent_id_regex": __import__("re").compile(r"^ci-agent-")},
    )
    action = _make_action(agent_id="ci-agent-001")
    policy = _make_policy_set(warn=[rule])

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.WARN


def test_payload_path_regex_matches():
    rule = _make_rule(
        id="payload-regex-rule",
        conditions={},
        regex_conditions={"payload.environment_regex": __import__("re").compile(r"^prod(uction)?$")},
    )
    action = _make_action(payload={"environment": "production"})
    policy = _make_policy_set(warn=[rule])

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.WARN


def test_payload_path_regex_no_match():
    rule = _make_rule(
        id="payload-regex-rule",
        conditions={},
        regex_conditions={"payload.environment_regex": __import__("re").compile(r"^prod(uction)?$")},
    )
    action = _make_action(payload={"environment": "staging"})
    policy = _make_policy_set(warn=[rule])

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.ALLOW


# ---------------------------------------------------------------------------
# Payload path validation
# ---------------------------------------------------------------------------


def test_payload_regex_empty_segment_raises():
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: rule-1\n"
        "    conditions:\n"
        '      payload..branch_regex: "^feature/"\n'
        '    reason: "test"\n'
    )

    with pytest.raises(PolicyValidationError, match="unsupported condition field"):
        load_policy_yaml(yaml_str)


def test_payload_empty_segment_raises():
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: rule-1\n"
        "    conditions:\n"
        '      payload..env: "production"\n'
        '    reason: "test"\n'
    )

    with pytest.raises(PolicyValidationError, match="unsupported condition field"):
        load_policy_yaml(yaml_str)


def test_payload_path_too_deep_raises():
    deep_path = "payload." + ".".join(f"seg{i}" for i in range(11))  # 11 segments
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: rule-1\n"
        "    conditions:\n"
        f'      {deep_path}: "value"\n'
        '    reason: "test"\n'
    )

    with pytest.raises(PolicyValidationError, match="unsupported condition field"):
        load_policy_yaml(yaml_str)


# ---------------------------------------------------------------------------
# Collection type rejection
# ---------------------------------------------------------------------------


def test_condition_value_list_raises():
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: rule-1\n"
        "    conditions:\n"
        "      action_type: [code_write, data_mutate]\n"
        '    reason: "test"\n'
    )

    with pytest.raises(PolicyValidationError, match="must not be a collection"):
        load_policy_yaml(yaml_str)


def test_condition_value_dict_raises():
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: rule-1\n"
        "    conditions:\n"
        "      action_type: {key: value}\n"
        '    reason: "test"\n'
    )

    with pytest.raises(PolicyValidationError, match="must not be a collection"):
        load_policy_yaml(yaml_str)


# ---------------------------------------------------------------------------
# AND behavior — both exact and regex must match
# ---------------------------------------------------------------------------


def test_regex_and_exact_both_must_match():
    """Both exact condition AND regex condition must match for the rule to fire."""
    import re as _re

    rule = _make_rule(
        id="combined-rule",
        conditions={"action_type": "code_write"},
        regex_conditions={"target_resource_regex": _re.compile(r"^repo:infra/")},
    )
    action = _make_action(
        action_type="code_write",
        target_resource="repo:infra/platform",
    )
    policy = _make_policy_set(warn=[rule])

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.WARN
    assert "combined-rule" in result.matched_rules


# ---------------------------------------------------------------------------
# ReDoS heuristic — nested quantifier guard
# ---------------------------------------------------------------------------


def test_nested_quantifier_pattern_raises():
    """Pattern (a+)+ triggers the nested-quantifier guard and must be rejected."""
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: redos-rule\n"
        "    conditions:\n"
        '      target_resource_regex: "(a+)+"\n'
        '    reason: "test"\n'
    )

    with pytest.raises(PolicyValidationError, match="catastrophic backtracking"):
        load_policy_yaml(yaml_str)


def test_overlapping_alternation_pattern_raises():
    """Pattern ([a-z]+)* also triggers the nested-quantifier guard."""
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: redos-rule\n"
        "    conditions:\n"
        '      target_resource_regex: "([a-z]+)*"\n'
        '    reason: "test"\n'
    )

    with pytest.raises(PolicyValidationError, match="catastrophic backtracking"):
        load_policy_yaml(yaml_str)


def test_safe_pattern_with_quantifier_on_non_group_accepted():
    """Pattern a+ has a quantifier but no enclosing group — must be accepted."""
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: safe-rule\n"
        "    conditions:\n"
        '      target_resource_regex: "a+"\n'
        '    reason: "test"\n'
    )

    result = load_policy_yaml(yaml_str)

    assert result.warn[0].id == "safe-rule"


def test_safe_pattern_with_group_no_quantifier_accepted():
    """Pattern (foo|bar) has a group without a quantifier — must be accepted."""
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: safe-rule\n"
        "    conditions:\n"
        '      target_resource_regex: "(foo|bar)"\n'
        '    reason: "test"\n'
    )

    result = load_policy_yaml(yaml_str)

    assert result.warn[0].id == "safe-rule"


def test_safe_optional_group_pattern_accepted():
    """Pattern (uction)? is an optional group — no nested quantifier — must be accepted."""
    yaml_str = _make_policy_yaml(
        "warn:\n"
        "  - id: safe-rule\n"
        "    conditions:\n"
        '      target_resource_regex: "^prod(uction)?$"\n'
        '    reason: "test"\n'
    )

    result = load_policy_yaml(yaml_str)

    assert result.warn[0].id == "safe-rule"


def test_payload_contains_regex_rejects_nested_quantifier_pattern():
    """payload_contains_regex conditions go through _check_regex_safety — nested quantifiers rejected."""
    yaml_str = _make_policy_yaml(
        "hard_blocks:\n"
        "  - id: redos-payload-rule\n"
        "    conditions:\n"
        '      payload_contains_regex: "(a+)+$"\n'
        '    reason: "test"\n'
    )

    with pytest.raises(PolicyValidationError, match="catastrophic backtracking"):
        load_policy_yaml(yaml_str)


def test_regex_fails_exact_passes_no_match():
    """Rule misses when regex fails even though exact condition matches."""
    import re as _re

    rule = _make_rule(
        id="combined-rule",
        conditions={"action_type": "code_write"},
        regex_conditions={"target_resource_regex": _re.compile(r"^repo:infra/")},
    )
    action = _make_action(
        action_type="code_write",
        target_resource="repo:app/backend",  # fails regex
    )
    policy = _make_policy_set(warn=[rule])

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.ALLOW


# ---------------------------------------------------------------------------
# DSL reconciliation — schema_version and unsupported condition keys
# ---------------------------------------------------------------------------


def test_policy_format_schema_version_is_0_2_0():
    """The engine accepts schema_version "0.2.0" — verify this matches the constant."""
    from voscus.engine.action_schema import SCHEMA_VERSION
    assert SCHEMA_VERSION == "0.2.0"
    policy = load_policy_yaml(_make_policy_yaml())
    assert policy.schema_version == "0.2.0"


def test_environment_is_not_a_supported_direct_condition_key():
    """`environment` is not in SUPPORTED_DIRECT_CONDITION_FIELDS; use `execution_scope`."""
    from voscus.engine.policy_engine import SUPPORTED_DIRECT_CONDITION_FIELDS
    assert "environment" not in SUPPORTED_DIRECT_CONDITION_FIELDS
    yaml = _make_policy_yaml("""
hard_blocks:
  - id: env-test
    conditions:
      environment: production
    reason: test
""")
    with pytest.raises(PolicyValidationError, match="unsupported condition"):
        load_policy_yaml(yaml)


def test_payload_contains_secret_is_not_a_supported_condition_key():
    """`payload_contains_secret` is not supported; use `payload_contains_regex` instead."""
    from voscus.engine.policy_engine import SPECIALIZED_CONDITION_KEYS
    assert "payload_contains_secret" not in SPECIALIZED_CONDITION_KEYS
    assert "payload_contains_regex" in SPECIALIZED_CONDITION_KEYS
    yaml = _make_policy_yaml("""
hard_blocks:
  - id: secret-test
    conditions:
      payload_contains_secret: true
    reason: test
""")
    with pytest.raises(PolicyValidationError, match="unsupported condition"):
        load_policy_yaml(yaml)
