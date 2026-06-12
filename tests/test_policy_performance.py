"""Lightweight performance-shape regression tests for policy evaluation."""

import re

from tests.factories import make_action, make_policy_set, make_rule
from voscus.engine.policy_engine import (
    MAX_PAYLOAD_SCAN_NODES,
    MAX_RULES_PER_LEVEL,
    PolicyEvaluationStats,
    _eval_payload_contains_regex,
    evaluate_policy,
)
from voscus.engine.types import PolicyDecision


def test_evaluate_policy_collects_all_matches_at_max_rule_count():
    rules = [
        make_rule(id=f"warn-{i:04d}", conditions={"action_type": "code_write"})
        for i in range(MAX_RULES_PER_LEVEL)
    ]
    policy = make_policy_set(warn=rules)

    result = evaluate_policy(make_action(action_type="code_write"), policy)

    assert result.decision == PolicyDecision.WARN
    assert result.matched_count == MAX_RULES_PER_LEVEL
    assert result.matched_policy_ids[0] == "warn-0000"
    assert result.matched_policy_ids[-1] == f"warn-{MAX_RULES_PER_LEVEL - 1:04d}"


def test_evaluate_policy_stats_count_rules_evaluated():
    rules = [
        make_rule(id=f"warn-{i:04d}", conditions={"action_type": "code_write"})
        for i in range(MAX_RULES_PER_LEVEL)
    ]
    policy = make_policy_set(warn=rules)
    stats = PolicyEvaluationStats()

    evaluate_policy(make_action(action_type="code_write"), policy, stats=stats)

    assert stats.rules_evaluated == MAX_RULES_PER_LEVEL
    assert stats.matched_rules == MAX_RULES_PER_LEVEL
    assert stats.level_evaluated == "warn"


def test_payload_scan_limit_remains_bounded_for_large_payloads():
    payload = {f"key_{i}": f"harmless_{i}" for i in range(MAX_PAYLOAD_SCAN_NODES)}
    payload["late_secret"] = "SECRET_TOKEN"
    stats = PolicyEvaluationStats()

    result = _eval_payload_contains_regex(payload, re.compile("SECRET_TOKEN"), stats=stats)

    assert result is True  # conservative match: assume match when scan is truncated
    assert stats.payload_nodes_scanned == MAX_PAYLOAD_SCAN_NODES
    assert stats.max_payload_depth == 1
    assert stats.payload_scan_stop_reason == "node_limit"
