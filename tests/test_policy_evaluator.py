"""Tests for specialized condition operators in the Voscus policy evaluator."""

import json
import re

import pytest

from voscus.engine.action_schema import (
    Action,
    ActionContext,
    ActionPermissions,
    ActionReversibility,
)
from voscus.engine.policy_engine import (
    MAX_PAYLOAD_PATH_DEPTH,
    MAX_PAYLOAD_SCAN_NODES,
    MAX_REGEX_CONDITIONS_PER_RULE,
    MAX_REGEX_PATTERN_LENGTH,
    PiiColumnsCondition,
    PolicyEvaluationResult,
    PolicyRule,
    PolicySet,
    PolicyValidationError,
    RowCountCondition,
    ScanState,
    SPECIALIZED_CONDITION_KEYS,
    _SPECIALIZED_CONDITION_EVALUATORS,
    _SPECIALIZED_CONDITION_PARSERS,
    _eval_payload_contains_regex,
    evaluate_policy,
    load_policy_yaml,
)
from voscus.engine.types import PolicyDecision


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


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
    return (
        'schema_version: "1.0"\n'
        'policy_version: "2026.06.09"\n'
        'name: "test-policy"\n'
        'source: "test"\n'
    ) + extra


def _make_policy_set(**overrides) -> PolicySet:
    defaults = {
        "schema_version": "1.0",
        "policy_version": "2026.06.09",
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


def _make_warn_yaml(rule_id: str, conditions_yaml: str, reason: str = "test") -> str:
    return _make_policy_yaml(
        f"warn:\n"
        f"  - id: {rule_id!r}\n"
        f"    conditions:\n"
        f"{conditions_yaml}"
        f'    reason: "{reason}"\n'
    )


def _make_hard_block_yaml(rule_id: str, conditions_yaml: str, reason: str = "test") -> str:
    return _make_policy_yaml(
        f"hard_blocks:\n"
        f"  - id: {rule_id!r}\n"
        f"    conditions:\n"
        f"{conditions_yaml}"
        f'    reason: "{reason}"\n'
    )


# ---------------------------------------------------------------------------
# Section A — payload_contains_regex, parse-time
# ---------------------------------------------------------------------------


def test_payload_contains_regex_loads_successfully():
    yaml_str = _make_warn_yaml(
        "pcr-rule",
        '      payload_contains_regex: "(AKIA|SECRET)"\n',
    )
    policy = load_policy_yaml(yaml_str)

    assert len(policy.warn) == 1
    assert "payload_contains_regex" in policy.warn[0].specialized_conditions
    assert isinstance(
        policy.warn[0].specialized_conditions["payload_contains_regex"],
        re.Pattern,
    )


def test_payload_contains_regex_invalid_pattern_raises():
    yaml_str = _make_warn_yaml(
        "pcr-rule",
        '      payload_contains_regex: "[unclosed"\n',
    )
    with pytest.raises(PolicyValidationError, match="invalid regex pattern"):
        load_policy_yaml(yaml_str)


def test_payload_contains_regex_empty_string_raises():
    yaml_str = _make_warn_yaml(
        "pcr-rule",
        '      payload_contains_regex: ""\n',
    )
    with pytest.raises(PolicyValidationError, match="non-empty string"):
        load_policy_yaml(yaml_str)


def test_payload_contains_regex_too_long_raises():
    long_pattern = "a" * (MAX_REGEX_PATTERN_LENGTH + 1)
    yaml_str = _make_warn_yaml(
        "pcr-rule",
        f'      payload_contains_regex: "{long_pattern}"\n',
    )
    with pytest.raises(PolicyValidationError, match="exceeds maximum length"):
        load_policy_yaml(yaml_str)


# ---------------------------------------------------------------------------
# Section B — payload_contains_regex, evaluation
# ---------------------------------------------------------------------------


def test_payload_contains_regex_matches_top_level_string():
    yaml_str = _make_warn_yaml(
        "secret-rule",
        '      payload_contains_regex: "SECRET"\n',
        reason="Secret found",
    )
    policy = load_policy_yaml(yaml_str)
    action = _make_action(payload={"db_password": "SECRET_VALUE"})

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.WARN
    assert "secret-rule" in result.matched_policy_ids


def test_payload_contains_regex_matches_nested_dict_value():
    yaml_str = _make_warn_yaml(
        "secret-rule",
        '      payload_contains_regex: "AKIA"\n',
    )
    policy = load_policy_yaml(yaml_str)
    action = _make_action(payload={"config": {"api_key": "AKIAEXAMPLE123"}})

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.WARN


def test_payload_contains_regex_matches_list_item():
    yaml_str = _make_warn_yaml(
        "secret-rule",
        '      payload_contains_regex: "PASSWORD"\n',
    )
    policy = load_policy_yaml(yaml_str)
    action = _make_action(payload={"values": ["clean_value", "contains_PASSWORD_here"]})

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.WARN


def test_payload_contains_regex_skips_non_string_values():
    """Integer and boolean payload values must not be scanned as strings."""
    yaml_str = _make_warn_yaml(
        "secret-rule",
        '      payload_contains_regex: "42"\n',
    )
    policy = load_policy_yaml(yaml_str)
    # payload has integer 42 and boolean True — neither should match "42"
    action = _make_action(payload={"count": 42, "flag": True})

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.ALLOW


def test_payload_contains_regex_no_match_empty_payload():
    yaml_str = _make_warn_yaml(
        "secret-rule",
        '      payload_contains_regex: "SECRET"\n',
    )
    policy = load_policy_yaml(yaml_str)
    action = _make_action(payload={})

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.ALLOW


# ---------------------------------------------------------------------------
# Section C — payload_contains_regex, scan limits
# ---------------------------------------------------------------------------


def test_payload_contains_regex_node_limit_stops_scan():
    """A secret positioned past MAX_PAYLOAD_SCAN_NODES nodes is not matched (graceful truncation)."""
    # Flat dict: MAX_PAYLOAD_SCAN_NODES non-matching values, then the secret at the end.
    # Scan visits 1 node for the dict call, then N nodes for values.
    # Node counting: call 1 = outer dict, calls 2..N+1 = values.
    # At call MAX_PAYLOAD_SCAN_NODES + 1, counter exceeds limit → return False.
    large_payload: dict = {f"key_{i}": f"harmless_{i}" for i in range(MAX_PAYLOAD_SCAN_NODES)}
    large_payload["match_target"] = "SECRET_TOKEN"

    pattern = re.compile("SECRET_TOKEN")
    result = _eval_payload_contains_regex(large_payload, pattern)

    assert result is False


def test_payload_contains_regex_depth_limit_stops_scan():
    """A secret nested past MAX_PAYLOAD_PATH_DEPTH levels is not matched (depth guard)."""
    # Build a chain MAX_PAYLOAD_PATH_DEPTH + 1 levels deep.
    deep_payload: dict = {}
    current: dict = deep_payload
    for _ in range(MAX_PAYLOAD_PATH_DEPTH):
        inner: dict = {}
        current["nested"] = inner
        current = inner
    # Place the secret one level below the depth limit (unreachable).
    current["secret"] = "MATCH_ME"

    pattern = re.compile("MATCH_ME")
    result = _eval_payload_contains_regex(deep_payload, pattern)

    assert result is False


def test_payload_contains_regex_not_counted_in_regex_limit():
    """payload_contains_regex must not count toward MAX_REGEX_CONDITIONS_PER_RULE."""
    # Build a rule with exactly MAX_REGEX_CONDITIONS_PER_RULE payload _regex conditions
    # plus one payload_contains_regex — total exceeds the cap only if both were counted.
    cond_lines = "\n".join(
        f'      payload.field{i}_regex: "^val{i}$"'
        for i in range(MAX_REGEX_CONDITIONS_PER_RULE)
    )
    yaml_str = _make_warn_yaml(
        "combined-rule",
        f"{cond_lines}\n"
        '      payload_contains_regex: "(SECRET)"\n',
    )

    # Should load without raising — payload_contains_regex does not count toward the limit.
    policy = load_policy_yaml(yaml_str)
    assert len(policy.warn) == 1


# ---------------------------------------------------------------------------
# Section D — row_count, parse-time
# ---------------------------------------------------------------------------


def test_row_count_gt_loads_as_row_count_condition():
    yaml_str = _make_warn_yaml(
        "rc-rule",
        "      row_count:\n        gt: 10000\n",
    )
    policy = load_policy_yaml(yaml_str)

    cond = policy.warn[0].specialized_conditions["row_count"]
    assert isinstance(cond, RowCountCondition)
    assert cond.op == "gt"
    assert cond.value == 10000


@pytest.mark.parametrize("op", ["gt", "gte", "lt", "lte", "eq"])
def test_row_count_all_operators_load(op):
    yaml_str = _make_warn_yaml(
        f"rc-{op}",
        f"      row_count:\n        {op}: 500\n",
    )
    policy = load_policy_yaml(yaml_str)

    cond = policy.warn[0].specialized_conditions["row_count"]
    assert isinstance(cond, RowCountCondition)
    assert cond.op == op


def test_row_count_unknown_operator_raises():
    yaml_str = _make_warn_yaml(
        "rc-rule",
        "      row_count:\n        greater_than: 10000\n",
    )
    with pytest.raises(PolicyValidationError, match="unsupported operator"):
        load_policy_yaml(yaml_str)


def test_row_count_not_a_dict_raises():
    yaml_str = _make_warn_yaml(
        "rc-rule",
        "      row_count: 10000\n",
    )
    with pytest.raises(PolicyValidationError, match="must be a mapping"):
        load_policy_yaml(yaml_str)


def test_row_count_multiple_keys_raises():
    yaml_str = _make_warn_yaml(
        "rc-rule",
        "      row_count:\n        gt: 1000\n        lt: 50000\n",
    )
    with pytest.raises(PolicyValidationError, match="exactly one operator key"):
        load_policy_yaml(yaml_str)


def test_row_count_bool_threshold_raises():
    """YAML true is a Python bool — must not be accepted as a numeric threshold."""
    yaml_str = _make_warn_yaml(
        "rc-rule",
        "      row_count:\n        gt: true\n",
    )
    with pytest.raises(PolicyValidationError, match="must be a number"):
        load_policy_yaml(yaml_str)


# ---------------------------------------------------------------------------
# Section E — row_count, evaluation
# ---------------------------------------------------------------------------


def test_row_count_gt_matches():
    yaml_str = _make_warn_yaml(
        "rc-rule",
        "      row_count:\n        gt: 10000\n",
        reason="Large export",
    )
    policy = load_policy_yaml(yaml_str)
    action = _make_action(payload={"row_count": 50000})

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.WARN


def test_row_count_gt_no_match():
    yaml_str = _make_warn_yaml(
        "rc-rule",
        "      row_count:\n        gt: 10000\n",
    )
    policy = load_policy_yaml(yaml_str)
    action = _make_action(payload={"row_count": 5000})

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.ALLOW


def test_row_count_missing_from_payload_no_match():
    yaml_str = _make_warn_yaml(
        "rc-rule",
        "      row_count:\n        gt: 10000\n",
    )
    policy = load_policy_yaml(yaml_str)
    action = _make_action(payload={})

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.ALLOW


def test_row_count_non_numeric_payload_no_match():
    yaml_str = _make_warn_yaml(
        "rc-rule",
        "      row_count:\n        gt: 10000\n",
    )
    policy = load_policy_yaml(yaml_str)
    action = _make_action(payload={"row_count": "lots"})

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.ALLOW


# ---------------------------------------------------------------------------
# Section F — pii_columns, parse-time
# ---------------------------------------------------------------------------


def test_pii_columns_contains_any_loads_as_pii_columns_condition():
    yaml_str = _make_warn_yaml(
        "pii-rule",
        "      pii_columns:\n        contains_any:\n          - email\n          - ssn\n",
    )
    policy = load_policy_yaml(yaml_str)

    cond = policy.warn[0].specialized_conditions["pii_columns"]
    assert isinstance(cond, PiiColumnsCondition)
    assert cond.mode == "contains_any"
    # Values stored as lowercased frozenset
    assert cond.values == frozenset({"email", "ssn"})


def test_pii_columns_unknown_mode_raises():
    yaml_str = _make_warn_yaml(
        "pii-rule",
        "      pii_columns:\n        has_any:\n          - email\n",
    )
    with pytest.raises(PolicyValidationError, match="unknown mode"):
        load_policy_yaml(yaml_str)


def test_pii_columns_not_a_dict_raises():
    yaml_str = _make_warn_yaml(
        "pii-rule",
        "      pii_columns:\n        - email\n        - ssn\n",
    )
    with pytest.raises(PolicyValidationError, match="must be a mapping"):
        load_policy_yaml(yaml_str)


def test_pii_columns_empty_list_raises():
    yaml_str = _make_warn_yaml(
        "pii-rule",
        "      pii_columns:\n        contains_any: []\n",
    )
    with pytest.raises(PolicyValidationError, match="must not be empty"):
        load_policy_yaml(yaml_str)


# ---------------------------------------------------------------------------
# Section G — pii_columns, evaluation
# ---------------------------------------------------------------------------


def test_pii_columns_contains_any_matches():
    yaml_str = _make_warn_yaml(
        "pii-rule",
        "      pii_columns:\n        contains_any:\n          - email\n          - ssn\n",
        reason="PII detected",
    )
    policy = load_policy_yaml(yaml_str)
    action = _make_action(payload={"columns": ["user_id", "email", "phone"]})

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.WARN


def test_pii_columns_contains_any_no_match():
    yaml_str = _make_warn_yaml(
        "pii-rule",
        "      pii_columns:\n        contains_any:\n          - email\n          - ssn\n",
    )
    policy = load_policy_yaml(yaml_str)
    action = _make_action(payload={"columns": ["user_id", "name", "created_at"]})

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.ALLOW


def test_pii_columns_contains_all_matches():
    yaml_str = _make_warn_yaml(
        "pii-rule",
        "      pii_columns:\n        contains_all:\n          - email\n          - ssn\n",
        reason="Full PII export",
    )
    policy = load_policy_yaml(yaml_str)
    action = _make_action(payload={"columns": ["email", "ssn", "created_at"]})

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.WARN


def test_pii_columns_contains_all_partial_miss():
    yaml_str = _make_warn_yaml(
        "pii-rule",
        "      pii_columns:\n        contains_all:\n          - email\n          - ssn\n",
    )
    policy = load_policy_yaml(yaml_str)
    # Only email present, ssn missing — must not match
    action = _make_action(payload={"columns": ["email", "created_at"]})

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.ALLOW


def test_pii_columns_case_insensitive_match():
    yaml_str = _make_warn_yaml(
        "pii-rule",
        "      pii_columns:\n        contains_any:\n          - email\n          - phone_number\n",
    )
    policy = load_policy_yaml(yaml_str)
    action = _make_action(payload={"columns": ["EMAIL", "Phone_Number", "id"]})

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.WARN


def test_pii_columns_missing_columns_key_no_match():
    yaml_str = _make_warn_yaml(
        "pii-rule",
        "      pii_columns:\n        contains_any:\n          - email\n",
    )
    policy = load_policy_yaml(yaml_str)
    action = _make_action(payload={"rows": []})

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.ALLOW


def test_pii_columns_non_string_items_in_columns_graceful():
    """Non-string items in payload['columns'] are silently skipped; string items still checked."""
    yaml_str = _make_warn_yaml(
        "pii-rule",
        "      pii_columns:\n        contains_any:\n          - email\n",
    )
    policy = load_policy_yaml(yaml_str)
    # Mixed list: string "email" should still match despite non-string neighbours
    action = _make_action(payload={"columns": ["email", 123, None]})

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.WARN


# ---------------------------------------------------------------------------
# Section H — BLOCK integration + cross-operator AND + serialization
# ---------------------------------------------------------------------------


def test_payload_contains_regex_triggers_hard_block():
    """End-to-end: payload_contains_regex in hard_blocks returns BLOCK."""
    yaml_str = _make_hard_block_yaml(
        "block-secret",
        '      payload_contains_regex: "(AKIA|SECRET_KEY)"\n',
        reason="Credential detected in payload.",
    )
    policy = load_policy_yaml(yaml_str)
    action = _make_action(payload={"db_password": "SECRET_KEY_abc123"})

    result = evaluate_policy(action, policy)

    assert result.decision == PolicyDecision.BLOCK
    assert "block-secret" in result.matched_policy_ids
    assert result.level == "hard_blocks"


def test_cross_operator_and_all_must_match():
    """All three condition types (exact, regex, specialized) must match for the rule to fire."""
    yaml_str = _make_warn_yaml(
        "combined-rule",
        "      action_type: data_mutate\n"
        '      target_resource_regex: "^repo:data/"\n'
        "      row_count:\n        gt: 10000\n",
        reason="Large data mutate",
    )
    policy = load_policy_yaml(yaml_str)

    # All three match → WARN
    action_match = _make_action(
        action_type="data_mutate",
        target_resource="repo:data/warehouse",
        payload={"row_count": 50000},
    )
    result = evaluate_policy(action_match, policy)
    assert result.decision == PolicyDecision.WARN

    # Wrong action_type → ALLOW
    action_wrong_type = _make_action(
        action_type="code_write",
        target_resource="repo:data/warehouse",
        payload={"row_count": 50000},
    )
    assert evaluate_policy(action_wrong_type, policy).decision == PolicyDecision.ALLOW

    # row_count too low → ALLOW
    action_low_count = _make_action(
        action_type="data_mutate",
        target_resource="repo:data/warehouse",
        payload={"row_count": 500},
    )
    assert evaluate_policy(action_low_count, policy).decision == PolicyDecision.ALLOW


def test_to_dict_is_json_serializable_with_specialized_match():
    yaml_str = _make_warn_yaml(
        "pii-rule",
        "      pii_columns:\n        contains_any:\n          - email\n",
    )
    policy = load_policy_yaml(yaml_str)
    action = _make_action(payload={"columns": ["email"]})

    result = evaluate_policy(action, policy)

    serialized = result.to_dict()
    # Must not raise
    json.dumps(serialized)
    assert serialized["decision"] == "WARN"


def test_no_policies_returns_allow():
    policy = _make_policy_set()
    result = evaluate_policy(_make_action(), policy)

    assert result.decision == PolicyDecision.ALLOW
    assert result.matched_policy_ids == []
    assert result.level is None


# ---------------------------------------------------------------------------
# Section I — Structural / invariant tests
# ---------------------------------------------------------------------------


def test_specialized_conditions_is_immutable():
    """PolicyRule.specialized_conditions must be a read-only MappingProxyType."""
    rule = _make_rule()

    with pytest.raises(TypeError):
        rule.specialized_conditions["new_key"] = "value"  # type: ignore[index]


def test_registry_completeness():
    """SPECIALIZED_CONDITION_KEYS, parsers, and evaluators must all have the same keys."""
    assert SPECIALIZED_CONDITION_KEYS == frozenset(_SPECIALIZED_CONDITION_PARSERS)
    assert SPECIALIZED_CONDITION_KEYS == frozenset(_SPECIALIZED_CONDITION_EVALUATORS)


def test_row_count_condition_is_frozen():
    """RowCountCondition must be immutable after construction."""
    from dataclasses import FrozenInstanceError

    cond = RowCountCondition(op="gt", value=100)

    with pytest.raises(FrozenInstanceError):
        cond.op = "lt"  # type: ignore[misc]


def test_scan_state_not_shared_between_evaluations():
    """Two consecutive evaluate_policy calls must not share ScanState — each gets a fresh one."""
    # Use a payload that would exhaust nodes if state were carried over from the first call.
    # Payload has ~MAX_PAYLOAD_SCAN_NODES // 2 entries, well within limits individually
    # but would fail if the counter weren't reset.
    large_payload = {f"k{i}": "MATCH_ME" for i in range(MAX_PAYLOAD_SCAN_NODES // 2)}

    yaml_str = _make_warn_yaml(
        "secret-rule",
        '      payload_contains_regex: "MATCH_ME"\n',
    )
    policy = load_policy_yaml(yaml_str)
    action = _make_action(payload=large_payload)

    result1 = evaluate_policy(action, policy)
    result2 = evaluate_policy(action, policy)

    # Both must match — if state were shared and exhausted on call 1, call 2 would ALLOW
    assert result1.decision == PolicyDecision.WARN
    assert result2.decision == PolicyDecision.WARN


def test_depth_and_node_limit_interaction_is_graceful():
    """A payload that hits both depth and node limits terminates without raising."""
    # Build a moderately deep (but not at limit) payload with many nodes per level.
    # This exercises the dual-guard code path.
    deep_wide: dict = {}
    current: dict = deep_wide
    for level in range(MAX_PAYLOAD_PATH_DEPTH - 2):
        # Each level has many keys to stress the node counter
        for j in range(100):
            current[f"l{level}_k{j}"] = f"harmless_{level}_{j}"
        inner: dict = {}
        current["_next"] = inner
        current = inner

    pattern = re.compile("NEVER_MATCHES_ANYTHING_HERE")
    # Must not raise; result does not matter (likely False)
    result = _eval_payload_contains_regex(deep_wide, pattern)
    assert isinstance(result, bool)


def test_pii_columns_condition_stores_lowercased_frozenset():
    """PiiColumnsCondition values must be stored as a lowercased frozenset."""
    cond = PiiColumnsCondition(mode="contains_any", values=frozenset({"email", "ssn"}))
    assert isinstance(cond.values, frozenset)
    assert "email" in cond.values
    assert "EMAIL" not in cond.values  # stored lowercased


def test_scan_state_starts_at_zero():
    state = ScanState()
    assert state.nodes_scanned == 0
