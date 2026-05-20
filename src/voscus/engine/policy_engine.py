"""Deterministic YAML-driven policy engine for Voscus Core."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from voscus.engine.action_schema import Action
from voscus.engine.types import PolicyDecision

PolicyConditionValue = str | bool | int | float | None
PolicyConditions = dict[str, PolicyConditionValue]

ALLOWED_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version", "policy_version", "name", "source",
        "hard_blocks", "require_approval", "warn",
    }
)
ALLOWED_RULE_KEYS = frozenset({"id", "description", "conditions", "reason"})
SUPPORTED_DIRECT_CONDITION_FIELDS = frozenset(
    {"action_type", "execution_scope", "target_system", "target_resource", "agent_id"}
)
REGEX_SUPPORTED_DIRECT_FIELDS = frozenset({"target_system", "target_resource", "agent_id"})
# Explicit blocklist — action_type and execution_scope do not support regex matching
REGEX_BLOCKED_DIRECT_FIELDS = SUPPORTED_DIRECT_CONDITION_FIELDS - REGEX_SUPPORTED_DIRECT_FIELDS

MAX_PAYLOAD_PATH_DEPTH = 10
MAX_RULES_PER_LEVEL = 1000
MAX_REGEX_PATTERN_LENGTH = 500
MAX_REGEX_GROUPS = 20
MAX_REGEX_CONDITIONS_PER_RULE = 10

# Match mode: "search" uses re.search (partial match).
# Use ^ and $ anchors in patterns for full-string matching.
# Future: "fullmatch" for strict matching without anchors.
REGEX_MATCH_MODE = "search"

POLICY_LEVEL_PRIORITY: tuple[tuple[str, PolicyDecision], ...] = (
    ("hard_blocks", PolicyDecision.BLOCK),
    ("require_approval", PolicyDecision.ESCALATE),
    ("warn", PolicyDecision.WARN),
)

_MISSING = object()


class PolicyValidationError(ValueError):
    """Raised when a policy file fails structural or semantic validation."""


@dataclass(kw_only=True, frozen=True)
class PolicyRule:
    """A single policy rule with match conditions and a reason."""

    id: str
    conditions: PolicyConditions
    reason: str
    description: str | None
    # Compiled patterns keyed by the original _regex condition key.
    # Use pattern.pattern to recover the source string for audit/serialization.
    # Do NOT serialize re.Pattern objects directly — they are not JSON-safe.
    regex_conditions: dict[str, re.Pattern[str]] = field(default_factory=dict)


@dataclass(kw_only=True, frozen=True)
class PolicySet:
    """A complete, validated set of policy rules loaded from a YAML file."""

    schema_version: str
    policy_version: str
    name: str
    source: str
    hard_blocks: list[PolicyRule]
    require_approval: list[PolicyRule]
    warn: list[PolicyRule]


@dataclass(kw_only=True, frozen=True)
# pylint: disable=too-many-instance-attributes
class PolicyEvaluationResult:
    """Outcome of evaluating a PolicySet against an Action."""

    decision: PolicyDecision
    matched_policy_ids: list[str]
    reasons: list[str]
    level: str | None
    policy_name: str
    policy_version: str
    matched_count: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize the result to a JSON-compatible dictionary."""
        return {
            "decision": self.decision.value,
            "matched_policy_ids": list(self.matched_policy_ids),
            "reasons": list(self.reasons),
            "level": self.level,
            "policy_name": self.policy_name,
            "policy_version": self.policy_version,
            "matched_count": self.matched_count,
        }


def evaluate_policy(action: Action, policy_set: PolicySet) -> PolicyEvaluationResult:
    """Evaluate a policy set against an action and return a deterministic result."""
    for level_name, decision in POLICY_LEVEL_PRIORITY:
        rules: list[PolicyRule] = getattr(policy_set, level_name)
        matched = sorted(
            [r for r in rules if _matches_rule(action, r)],
            key=lambda r: r.id,
        )
        if matched:
            return PolicyEvaluationResult(
                decision=decision,
                matched_policy_ids=[r.id for r in matched],
                reasons=[r.reason for r in matched],
                level=level_name,
                policy_name=policy_set.name,
                policy_version=policy_set.policy_version,
                matched_count=len(matched),
            )
    return PolicyEvaluationResult(
        decision=PolicyDecision.ALLOW,
        matched_policy_ids=[],
        reasons=[],
        level=None,
        policy_name=policy_set.name,
        policy_version=policy_set.policy_version,
        matched_count=0,
    )


def load_policy_yaml(raw_yaml: str) -> PolicySet:
    """Parse and validate a YAML string into a PolicySet."""
    try:
        data = yaml.safe_load(raw_yaml)
    except yaml.YAMLError as exc:
        raise PolicyValidationError(f"Invalid YAML: {exc}") from exc
    return _parse_policy_dict(data)


def load_policy_file(path: str | Path) -> PolicySet:
    """Read and validate a YAML policy file into a PolicySet."""
    resolved = Path(path)
    try:
        raw = resolved.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyValidationError(f"Cannot read policy file {resolved}: {exc}") from exc
    return load_policy_yaml(raw)


def _parse_policy_dict(data: Any) -> PolicySet:
    """Validate and parse a raw YAML dict into a PolicySet."""
    if not isinstance(data, dict):
        raise PolicyValidationError("Policy must be a YAML mapping at the top level")
    unknown = sorted(set(data) - ALLOWED_TOP_LEVEL_KEYS)
    if unknown:
        raise PolicyValidationError(f"Unknown policy field(s): {', '.join(unknown)}")
    for required in ("schema_version", "policy_version", "name", "source"):
        if required not in data:
            raise PolicyValidationError(f"Policy is missing required field: {required!r}")
    schema_version = _validate_non_empty_string("schema_version", data["schema_version"])
    policy_version = _validate_non_empty_string("policy_version", data["policy_version"])
    name = _validate_non_empty_string("name", data["name"])
    source = _validate_non_empty_string("source", data["source"])
    seen_ids: dict[str, str] = {}

    def _get_level(key: str) -> list[PolicyRule]:
        raw = data.get(key)
        return _parse_rule_list(raw if raw is not None else [], key, seen_ids)

    return PolicySet(
        schema_version=schema_version,
        policy_version=policy_version,
        name=name,
        source=source,
        hard_blocks=_get_level("hard_blocks"),
        require_approval=_get_level("require_approval"),
        warn=_get_level("warn"),
    )


def _parse_rule_list(rules: Any, level: str, seen_ids: dict[str, str]) -> list[PolicyRule]:
    """Validate and parse a list of rule dicts for a given policy level."""
    if not isinstance(rules, list):
        raise PolicyValidationError(f"{level!r} must be a list")
    if len(rules) > MAX_RULES_PER_LEVEL:
        raise PolicyValidationError(
            f"{level!r} exceeds maximum rule count of {MAX_RULES_PER_LEVEL}"
        )
    return [_parse_rule(rule, level, seen_ids) for rule in rules]


def _parse_rule(data: Any, level: str, seen_ids: dict[str, str]) -> PolicyRule:
    """Validate and parse a single rule dict."""
    if not isinstance(data, dict):
        raise PolicyValidationError(f"Each rule in {level!r} must be a mapping")
    unknown = sorted(set(str(k) for k in data) - ALLOWED_RULE_KEYS)
    if unknown:
        raise PolicyValidationError(
            f"Rule in {level!r} has unknown field(s): {', '.join(unknown)}"
        )
    missing = [k for k in ("id", "conditions", "reason") if k not in data]
    if missing:
        raise PolicyValidationError(
            f"Rule in {level!r} is missing field(s): {', '.join(missing)}"
        )
    rule_id = _validate_non_empty_string(f"Rule id in {level!r}", data["id"])
    if rule_id in seen_ids:
        raise PolicyValidationError(f"Duplicate rule id: {rule_id!r}")
    seen_ids[rule_id] = level
    reason = _validate_non_empty_string(f"Rule {rule_id!r} reason", data["reason"])
    description = None
    if "description" in data:
        description = _validate_non_empty_string(
            f"Rule {rule_id!r} description", data["description"]
        )
    raw_conditions = data["conditions"]
    if not isinstance(raw_conditions, dict):
        raise PolicyValidationError(f"Rule {rule_id!r}: conditions must be a mapping")
    if not raw_conditions:
        raise PolicyValidationError(f"Rule {rule_id!r}: conditions must not be empty")

    exact_conditions, regex_conditions = _parse_conditions(raw_conditions, rule_id)

    return PolicyRule(
        id=rule_id,
        conditions=exact_conditions,
        regex_conditions=regex_conditions,
        reason=reason,
        description=description,
    )


def _parse_conditions(
    conditions: dict[Any, Any], rule_id: str
) -> tuple[PolicyConditions, dict[str, re.Pattern[str]]]:
    """Split and validate a conditions dict into exact and regex parts."""
    exact: PolicyConditions = {}
    regex: dict[str, re.Pattern[str]] = {}
    for raw_key, value in conditions.items():
        key = str(raw_key)
        if not _is_supported_condition_key(key):
            raise PolicyValidationError(
                f"Rule {rule_id!r}: unsupported condition field {key!r}"
            )
        if key.endswith("_regex"):
            _validate_and_compile_regex(key, value, rule_id, regex)
        else:
            if isinstance(value, (list, dict)):
                raise PolicyValidationError(
                    f"Rule {rule_id!r}: condition {key!r} value must not be a collection"
                )
            exact[key] = value
    if len(regex) > MAX_REGEX_CONDITIONS_PER_RULE:
        raise PolicyValidationError(
            f"Rule {rule_id!r}: exceeds maximum of {MAX_REGEX_CONDITIONS_PER_RULE} "
            f"regex conditions per rule"
        )
    return exact, regex


def _validate_and_compile_regex(
    key: str, value: Any, rule_id: str, dest: dict[str, re.Pattern[str]]
) -> None:
    """Validate a single regex condition value and add the compiled pattern to dest."""
    if not isinstance(value, str) or not value.strip():
        raise PolicyValidationError(
            f"Rule {rule_id!r}: regex condition {key!r} must be a non-empty string"
        )
    if len(value) > MAX_REGEX_PATTERN_LENGTH:
        raise PolicyValidationError(
            f"Rule {rule_id!r}: regex pattern for {key!r} exceeds "
            f"maximum length of {MAX_REGEX_PATTERN_LENGTH}"
        )
    try:
        compiled = re.compile(value)
    except re.error as exc:
        raise PolicyValidationError(
            f"Rule {rule_id!r}: invalid regex pattern for {key!r}: {exc}"
        ) from exc
    if compiled.groups > MAX_REGEX_GROUPS:
        raise PolicyValidationError(
            f"Rule {rule_id!r}: regex pattern for {key!r} exceeds "
            f"maximum group count of {MAX_REGEX_GROUPS}"
        )
    dest[key] = compiled


def _is_valid_payload_path(path: str) -> bool:
    """Return True if path is a non-empty dot-path with no empty segments within max depth."""
    if not path:
        return False
    parts = path.split(".")
    if any(not part for part in parts):
        return False
    return len(parts) <= MAX_PAYLOAD_PATH_DEPTH


def _is_supported_exact_condition_key(key: str) -> bool:
    """Return True if key is a valid exact-match condition field."""
    if key in SUPPORTED_DIRECT_CONDITION_FIELDS:
        return True
    if key.startswith("payload."):
        return _is_valid_payload_path(key[len("payload."):])
    return False


def _is_supported_regex_condition_key(key: str) -> bool:
    """Return True if key is a valid regex condition field."""
    if not key.endswith("_regex"):
        return False
    base = key[: -len("_regex")]
    if base in REGEX_BLOCKED_DIRECT_FIELDS:
        return False
    if base in REGEX_SUPPORTED_DIRECT_FIELDS:
        return True
    if base.startswith("payload."):
        return _is_valid_payload_path(base[len("payload."):])
    return False


def _is_supported_condition_key(key: str) -> bool:
    """Return True if key is a valid condition field (exact or regex)."""
    if key.endswith("_regex"):
        return _is_supported_regex_condition_key(key)
    return _is_supported_exact_condition_key(key)


def _apply_regex(pattern: re.Pattern[str], value: str) -> bool:
    """Apply the configured regex match mode against a string value."""
    if REGEX_MATCH_MODE == "search":
        return bool(pattern.search(value))
    return bool(pattern.fullmatch(value))


def _validate_non_empty_string(field_name: str, value: Any) -> str:
    """Validate and return a non-empty stripped string, raising PolicyValidationError if invalid."""
    if not isinstance(value, (str, int, float)):
        raise PolicyValidationError(f"{field_name} must be a string")
    stripped = str(value).strip()
    if not stripped:
        raise PolicyValidationError(f"{field_name} must be a non-empty string")
    return stripped


def _resolve_payload_path(payload: dict[str, Any], path: str) -> Any:
    """Resolve a dot-separated path into a payload dict, returning _MISSING if absent."""
    parts = path.split(".")
    if len(parts) > MAX_PAYLOAD_PATH_DEPTH:
        return _MISSING
    current: Any = payload
    for part in parts:
        if not isinstance(current, dict):
            return _MISSING
        current = current.get(part, _MISSING)
        if current is _MISSING:
            return _MISSING
    return current


def _values_equal(actual: Any, expected: Any) -> bool:
    """Compare actual and expected condition values, normalising via str() as a fallback."""
    return actual == expected or str(actual) == str(expected)


def _matches_rule(action: Action, rule: PolicyRule) -> bool:
    """Return True if all rule conditions (exact and regex) match the action."""
    for key, expected in rule.conditions.items():
        if key in SUPPORTED_DIRECT_CONDITION_FIELDS:
            if not _values_equal(getattr(action, key), expected):
                return False
        else:
            path = key[len("payload."):]
            actual = _resolve_payload_path(action.payload, path)
            if actual is _MISSING or not _values_equal(actual, expected):
                return False
    for key, pattern in rule.regex_conditions.items():
        base = key[: -len("_regex")]
        if base in REGEX_SUPPORTED_DIRECT_FIELDS:
            actual_str = str(getattr(action, base))
        else:
            payload_path = base[len("payload."):]
            raw = _resolve_payload_path(action.payload, payload_path)
            if raw is _MISSING:
                return False
            actual_str = str(raw)
        if not _apply_regex(pattern, actual_str):
            return False
    return True
