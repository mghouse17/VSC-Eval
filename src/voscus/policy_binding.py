"""Canonical binding digest for complete policy semantics."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, is_dataclass
from typing import Any

from voscus.engine import policy_engine
from voscus.engine.policy_engine import PolicyRule, PolicySet

__all__ = ["policy_digest", "policy_material"]


def _specialized_value(value: Any) -> Any:
    if isinstance(value, re.Pattern):
        return {"pattern": value.pattern, "flags": value.flags}
    if is_dataclass(value):
        data = asdict(value)
        for key, item in tuple(data.items()):
            if isinstance(item, (set, frozenset)):
                data[key] = sorted(item)
        return data
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    return value


def _rule(rule: PolicyRule) -> dict[str, Any]:
    return {
        "id": rule.id,
        "reason": rule.reason,
        "description": rule.description,
        "conditions": dict(rule.conditions),
        "regex_conditions": {
            key: {"pattern": value.pattern, "flags": value.flags}
            for key, value in rule.regex_conditions.items()
        },
        "specialized_conditions": {
            key: _specialized_value(value)
            for key, value in rule.specialized_conditions.items()
        },
    }


def policy_material(policy_set: PolicySet) -> dict[str, Any]:
    """Return all authorization-relevant policy and evaluator semantics."""
    return {
        "digest_schema": 1,
        "policy": {
            "schema_version": policy_set.schema_version,
            "policy_version": policy_set.policy_version,
            "name": policy_set.name,
            "source": policy_set.source,
            # List order is intentional and authorization-relevant.
            "hard_blocks": [_rule(rule) for rule in policy_set.hard_blocks],
            "require_approval": [_rule(rule) for rule in policy_set.require_approval],
            "warn": [_rule(rule) for rule in policy_set.warn],
            "default_effect": "ALLOW",
        },
        "evaluator": {
            "level_priority": [
                [level, decision.value]
                for level, decision in policy_engine.POLICY_LEVEL_PRIORITY
            ],
            "regex_match_mode": policy_engine.REGEX_MATCH_MODE,
            "max_payload_path_depth": policy_engine.MAX_PAYLOAD_PATH_DEPTH,
            "max_payload_scan_nodes": policy_engine.MAX_PAYLOAD_SCAN_NODES,
            "max_payload_scan_string_length": (
                policy_engine.MAX_PAYLOAD_SCAN_STRING_LENGTH
            ),
            "max_rules_per_level": policy_engine.MAX_RULES_PER_LEVEL,
            "max_regex_pattern_length": policy_engine.MAX_REGEX_PATTERN_LENGTH,
            "max_regex_groups": policy_engine.MAX_REGEX_GROUPS,
            "max_regex_conditions_per_rule": (
                policy_engine.MAX_REGEX_CONDITIONS_PER_RULE
            ),
            "row_count_operators": sorted(policy_engine.ROW_COUNT_OPERATORS),
            "pii_column_modes": sorted(policy_engine.PII_COLUMN_MODES),
            "payload_limit_effect": "match_fail_closed",
            "evaluation_mode": "all_rules_at_first_matching_level",
        },
    }


def policy_digest(policy_set: PolicySet) -> str:
    """SHA-256 over deterministic, complete policy semantics."""
    encoded = json.dumps(
        policy_material(policy_set), sort_keys=True, separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
