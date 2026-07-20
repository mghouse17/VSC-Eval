"""Deterministic YAML-driven policy engine for Voscus Core."""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable

import yaml

from voscus.engine.action_schema import SCHEMA_VERSION, Action
from voscus.engine.types import PolicyDecision
from voscus.engine.validation import validate_non_empty_string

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

_DECISION_TO_LEVEL: MappingProxyType[PolicyDecision, str | None] = MappingProxyType(
    {decision: level_name for level_name, decision in POLICY_LEVEL_PRIORITY}
    | {PolicyDecision.ALLOW: None}
)

SPECIALIZED_CONDITION_KEYS = frozenset(
    {"payload_contains_regex", "row_count", "pii_columns"}
)
ROW_COUNT_OPERATORS = frozenset({"gt", "gte", "lt", "lte", "eq"})
PII_COLUMN_MODES = frozenset({"contains_any", "contains_all"})

# Maximum nodes visited during payload_contains_regex recursive scan.
# Protects against wide or deeply nested payloads causing excessive work.
# When exceeded, the scan conservatively returns True (assume match) to prevent bypassing blocks.
MAX_PAYLOAD_SCAN_NODES = 10_000

# Maximum characters per string value scanned by payload_contains_regex.
# Prevents a single oversized string from causing excessive regex work.
# Strings exceeding this limit are treated as matched (fail closed).
MAX_PAYLOAD_SCAN_STRING_LENGTH = 10_000

# Detects groups containing a quantifier that are themselves quantified — the classic
# ReDoS structure (e.g., (a+)+, ([a-z]*)+, (a*)*). Not exhaustive; full protection
# requires a safe-regex engine (RE2/timeout) in a later phase.
_NESTED_QUANTIFIER_RE = re.compile(r"\([^)]*[+*][^)]*\)[+*{]")

_MISSING = object()


class PolicyValidationError(ValueError):
    """Raised when a policy file fails structural or semantic validation."""


@dataclass(frozen=True, kw_only=True)
class RowCountCondition:
    """Parsed and validated row_count condition."""

    op: str  # one of ROW_COUNT_OPERATORS
    value: int | float


@dataclass(frozen=True, kw_only=True)
class PiiColumnsCondition:
    """Parsed and validated pii_columns condition."""

    mode: str  # "contains_any" or "contains_all"
    values: frozenset[str]  # lowercased at parse time; frozenset for O(1) lookup


@dataclass
class ScanState:
    """Mutable scan state shared across a single payload_contains_regex traversal."""

    nodes_scanned: int = 0


@dataclass
class PolicyEvaluationStats:
    """Optional counters for observing policy evaluation cost in tests or telemetry."""

    rules_evaluated: int = 0
    payload_regex_scans: int = 0
    payload_nodes_scanned: int = 0
    # Count of rules that matched at the triggering level only (not cumulative across levels).
    # evaluate_policy returns on the first matching level, so only one level ever contributes.
    matched_rules: int = 0
    level_evaluated: str | None = None
    max_payload_depth: int = 0
    payload_scan_stop_reason: str | None = None


# When adding a new operator:
#   1. Add the key to SPECIALIZED_CONDITION_KEYS
#   2. Add a condition type here (if the operator has structured state)
#   3. Add a parser to _SPECIALIZED_CONDITION_PARSERS
#   4. Add an evaluator to _SPECIALIZED_CONDITION_EVALUATORS
SpecializedConditionValue = re.Pattern[str] | RowCountCondition | PiiColumnsCondition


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
    # Values are re.Pattern[str], RowCountCondition, or PiiColumnsCondition depending on key.
    # Do NOT serialize re.Pattern objects directly — they are not JSON-safe.
    specialized_conditions: MappingProxyType[str, SpecializedConditionValue] = field(
        default_factory=lambda: MappingProxyType({})
    )


@dataclass(kw_only=True, frozen=True)
class PolicySet:
    """A complete, validated set of policy rules loaded from a YAML file."""

    schema_version: str
    policy_version: str
    name: str
    source: str
    hard_blocks: tuple[PolicyRule, ...]
    require_approval: tuple[PolicyRule, ...]
    warn: tuple[PolicyRule, ...]

    def __post_init__(self) -> None:
        for field_name in ("hard_blocks", "require_approval", "warn"):
            raw = getattr(self, field_name)
            if not isinstance(raw, tuple):
                object.__setattr__(self, field_name, tuple(raw))


@dataclass(kw_only=True, frozen=True)
# pylint: disable=too-many-instance-attributes
class PolicyEvaluationResult:
    """Outcome of evaluating a PolicySet against an Action."""

    decision: PolicyDecision
    matched_rules: tuple[str, ...]
    reasons: tuple[str, ...]
    # Internal classification matching YAML policy sections.
    # "require_approval" here is the YAML key, NOT the public decision vocabulary.
    # Public API uses FinalDecision.ESCALATE ("ESCALATE").
    level: str | None
    policy_name: str
    policy_version: str
    matched_count: int
    evaluated_at: datetime
    payload_scan_stop_reason: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.decision, PolicyDecision):
            raise PolicyValidationError(
                f"PolicyEvaluationResult.decision must be a PolicyDecision, "
                f"got {type(self.decision).__name__!r}"
            )
        expected_level = _DECISION_TO_LEVEL.get(self.decision)
        if self.level != expected_level:
            raise PolicyValidationError(
                f"PolicyEvaluationResult.level {self.level!r} is inconsistent "
                f"with decision {self.decision!r} (expected {expected_level!r})"
            )
        object.__setattr__(self, "matched_rules", tuple(self.matched_rules))
        object.__setattr__(self, "reasons", tuple(self.reasons))

    def to_dict(self) -> dict[str, Any]:
        """Serialize the result to a JSON-compatible dictionary."""
        return {
            "decision": self.decision.value,
            "matched_rules": list(self.matched_rules),
            "reasons": list(self.reasons),
            "level": self.level,
            "policy_name": self.policy_name,
            "policy_version": self.policy_version,
            "matched_count": self.matched_count,
            "evaluated_at": self.evaluated_at.isoformat(),
            "payload_scan_stop_reason": self.payload_scan_stop_reason,
        }


def evaluate_policy(
    action: Action,
    policy_set: PolicySet,
    *,
    stats: PolicyEvaluationStats | None = None,
) -> PolicyEvaluationResult:
    """Evaluate a policy set against an action and return a deterministic result."""
    evaluated_at = datetime.now(timezone.utc)
    for level_name, decision in POLICY_LEVEL_PRIORITY:
        rules: tuple[PolicyRule, ...] = getattr(policy_set, level_name)
        # All rules at this level are evaluated intentionally — auditability over short-circuit.
        # Early exit on the first match would hide subsequent rule triggers from audit logs and
        # weaken multi-rule explanation coverage.
        # Worst-case bound per level: MAX_RULES_PER_LEVEL × MAX_PAYLOAD_SCAN_NODES evaluations.
        # pylint: disable=fixme
        # TODO: Future option: evaluation_mode="audit" | "fast".
        #       audit: collect all matches (current default). fast: stop after first match.
        # pylint: enable=fixme
        matched = sorted(
            [r for r in rules if _matches_rule(action, r, stats=stats)],
            key=lambda r: r.id,
        )
        if stats is not None and matched:
            stats.matched_rules = len(matched)
            stats.level_evaluated = level_name
        if matched:
            return PolicyEvaluationResult(
                decision=decision,
                matched_rules=[r.id for r in matched],
                reasons=[r.reason for r in matched],
                level=level_name,
                policy_name=policy_set.name,
                policy_version=policy_set.policy_version,
                matched_count=len(matched),
                evaluated_at=evaluated_at,
                payload_scan_stop_reason=(
                    stats.payload_scan_stop_reason if stats is not None else None
                ),
            )
    return PolicyEvaluationResult(
        decision=PolicyDecision.ALLOW,
        matched_rules=[],
        reasons=[],
        level=None,
        policy_name=policy_set.name,
        policy_version=policy_set.policy_version,
        matched_count=0,
        evaluated_at=evaluated_at,
        payload_scan_stop_reason=stats.payload_scan_stop_reason if stats is not None else None,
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
    if schema_version != SCHEMA_VERSION:
        raise PolicyValidationError(
            f"Unsupported policy schema_version {schema_version!r}; expected {SCHEMA_VERSION!r}"
        )
    policy_version = _validate_non_empty_string("policy_version", data["policy_version"])
    name = _validate_non_empty_string("name", data["name"])
    source = _validate_non_empty_string("source", data["source"])
    seen_ids: dict[str, str] = {}

    def _get_level(key: str) -> tuple[PolicyRule, ...]:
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


def _parse_rule_list(rules: Any, level: str, seen_ids: dict[str, str]) -> tuple[PolicyRule, ...]:
    """Validate and parse a list of rule dicts for a given policy level."""
    if not isinstance(rules, list):
        raise PolicyValidationError(f"{level!r} must be a list")
    if len(rules) > MAX_RULES_PER_LEVEL:
        raise PolicyValidationError(
            f"{level!r} exceeds maximum rule count of {MAX_RULES_PER_LEVEL}"
        )
    return tuple(_parse_rule(rule, level, seen_ids) for rule in rules)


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

    exact_conditions, regex_conditions, specialized_dict = _parse_conditions(
        raw_conditions, rule_id
    )

    return PolicyRule(
        id=rule_id,
        conditions=exact_conditions,
        regex_conditions=regex_conditions,
        specialized_conditions=MappingProxyType(specialized_dict),
        reason=reason,
        description=description,
    )


def _parse_conditions(
    conditions: dict[Any, Any], rule_id: str
) -> tuple[PolicyConditions, dict[str, re.Pattern[str]], dict[str, SpecializedConditionValue]]:
    """Split and validate a conditions dict into exact, regex, and specialized parts."""
    exact: PolicyConditions = {}
    regex: dict[str, re.Pattern[str]] = {}
    specialized: dict[str, SpecializedConditionValue] = {}
    for raw_key, value in conditions.items():
        key = str(raw_key)
        if not _is_supported_condition_key(key):
            raise PolicyValidationError(
                f"Rule {rule_id!r}: unsupported condition field {key!r}"
            )
        if key in SPECIALIZED_CONDITION_KEYS:
            _SPECIALIZED_CONDITION_PARSERS[key](key, value, rule_id, specialized)
        elif key.endswith("_regex"):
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
    return exact, regex, specialized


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
    _check_regex_safety(value, rule_id, key)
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


def _check_regex_safety(pattern_str: str, rule_id: str, key: str) -> None:
    """Reject patterns with obvious nested-quantifier structure (Phase 0 ReDoS guard).

    Full protection requires RE2 or a timeout-capable regex engine in a later phase.
    """
    if _NESTED_QUANTIFIER_RE.search(pattern_str):
        raise PolicyValidationError(
            f"Rule {rule_id!r}: regex for {key!r} contains nested quantifiers "
            f"that may cause catastrophic backtracking"
        )


def _parse_payload_contains_regex(
    key: str,
    value: Any,
    rule_id: str,
    dest: dict[str, SpecializedConditionValue],
) -> None:
    """Validate and compile the payload_contains_regex pattern into dest."""
    tmp: dict[str, re.Pattern[str]] = {}
    _validate_and_compile_regex(key, value, rule_id, tmp)
    dest[key] = tmp[key]


def _parse_row_count(
    key: str,
    value: Any,
    rule_id: str,
    dest: dict[str, SpecializedConditionValue],
) -> None:
    """Validate and parse a row_count condition into dest."""
    if not isinstance(value, dict):
        raise PolicyValidationError(
            f"Rule {rule_id!r}: condition {key!r} must be a mapping with one operator key"
        )
    if len(value) != 1:
        raise PolicyValidationError(
            f"Rule {rule_id!r}: condition {key!r} must have exactly one operator key, "
            f"got {len(value)}"
        )
    op_key = next(iter(value))
    if op_key not in ROW_COUNT_OPERATORS:
        raise PolicyValidationError(
            f"Rule {rule_id!r}: condition {key!r} has unsupported operator {op_key!r}; "
            f"supported: {sorted(ROW_COUNT_OPERATORS)}"
        )
    threshold = value[op_key]
    if not isinstance(threshold, (int, float)) or isinstance(threshold, bool):
        raise PolicyValidationError(
            f"Rule {rule_id!r}: condition {key!r} threshold value must be a number, "
            f"got {type(threshold).__name__!r}"
        )
    dest[key] = RowCountCondition(op=op_key, value=threshold)


def _parse_pii_columns(
    key: str,
    value: Any,
    rule_id: str,
    dest: dict[str, SpecializedConditionValue],
) -> None:
    """Validate and parse a pii_columns condition into dest."""
    if not isinstance(value, dict):
        raise PolicyValidationError(
            f"Rule {rule_id!r}: condition {key!r} must be a mapping"
        )
    unknown_modes = sorted(set(str(k) for k in value) - PII_COLUMN_MODES)
    if unknown_modes:
        raise PolicyValidationError(
            f"Rule {rule_id!r}: condition {key!r} has unknown mode(s): "
            f"{', '.join(unknown_modes)}; supported: {sorted(PII_COLUMN_MODES)}"
        )
    if len(value) != 1:
        raise PolicyValidationError(
            f"Rule {rule_id!r}: condition {key!r} must have exactly one mode key, "
            f"got {len(value)}"
        )
    mode = next(iter(value))
    target_list = value[mode]
    if not isinstance(target_list, list):
        raise PolicyValidationError(
            f"Rule {rule_id!r}: condition {key!r} mode {mode!r} value must be a list"
        )
    if not target_list:
        raise PolicyValidationError(
            f"Rule {rule_id!r}: condition {key!r} mode {mode!r} list must not be empty"
        )
    for i, item in enumerate(target_list):
        if not isinstance(item, str):
            raise PolicyValidationError(
                f"Rule {rule_id!r}: condition {key!r} mode {mode!r} list item {i} "
                f"must be a string"
            )
    dest[key] = PiiColumnsCondition(
        mode=mode,
        values=frozenset(item.lower() for item in target_list),
    )


def _scan_payload_for_regex(  # pylint: disable=too-many-return-statements,too-many-branches
    value: Any,
    pattern: re.Pattern[str],
    depth: int,
    state: ScanState,
    stats: PolicyEvaluationStats | None = None,
) -> bool:
    """Recursively scan every string in a payload structure for a regex match.

    Both dict keys and values are scanned (keys are strings too): a prohibited
    token placed as a dict key must not evade a hard-block payload_contains_regex
    rule. Keys traverse the same recursion as values, so the fail-closed
    node/depth/string-length limits apply to them identically.

    Fail closed: payload_contains_regex is used in hard-block security rules.
    Failing closed prevents attackers from evading inspection by constructing
    intentionally large or deeply-nested payloads that exceed traversal limits.
    """
    state.nodes_scanned += 1
    if stats is not None:
        stats.payload_nodes_scanned += 1
        stats.max_payload_depth = max(stats.max_payload_depth, depth)
    if state.nodes_scanned >= MAX_PAYLOAD_SCAN_NODES:
        if stats is not None and stats.payload_scan_stop_reason is None:
            stats.payload_scan_stop_reason = "node_limit"
        return True  # Fail closed: scan truncated, treat as matched
    if depth >= MAX_PAYLOAD_PATH_DEPTH:
        if stats is not None and stats.payload_scan_stop_reason is None:
            stats.payload_scan_stop_reason = "depth_limit"
        return True  # Fail closed: scan truncated, treat as matched
    if isinstance(value, str):
        if len(value) > MAX_PAYLOAD_SCAN_STRING_LENGTH:
            if stats is not None and stats.payload_scan_stop_reason is None:
                stats.payload_scan_stop_reason = "string_length"
            return True  # Fail closed
        return _apply_regex(pattern, value)
    if isinstance(value, (dict, MappingProxyType)):
        # Scan keys as well as values (chain flattens each (key, value) pair to
        # key, value, …) so a prohibited token placed as a dict key cannot evade
        # inspection. Keys recurse through the same path, so the fail-closed
        # limits apply to them identically.
        for child in itertools.chain.from_iterable(value.items()):
            if _scan_payload_for_regex(child, pattern, depth + 1, state, stats):
                return True
            if state.nodes_scanned >= MAX_PAYLOAD_SCAN_NODES:
                if stats is not None and stats.payload_scan_stop_reason is None:
                    stats.payload_scan_stop_reason = "node_limit"
                return True  # Fail closed: scan truncated, treat as matched
        return False
    if isinstance(value, list):
        for item in value:
            if _scan_payload_for_regex(item, pattern, depth + 1, state, stats):
                return True
            if state.nodes_scanned >= MAX_PAYLOAD_SCAN_NODES:
                if stats is not None and stats.payload_scan_stop_reason is None:
                    stats.payload_scan_stop_reason = "node_limit"
                return True  # Fail closed: scan truncated, treat as matched
    # int, float, bool, None — skip
    return False


def _eval_payload_contains_regex(
    payload: dict[str, Any],
    pattern: re.Pattern[str],
    stats: PolicyEvaluationStats | None = None,
) -> bool:
    """Evaluate a payload_contains_regex condition against a payload."""
    if stats is not None:
        stats.payload_regex_scans += 1
    state = ScanState()
    return _scan_payload_for_regex(payload, pattern, depth=0, state=state, stats=stats)


def _cmp_gt(a: float, b: float) -> bool:
    return a > b


def _cmp_gte(a: float, b: float) -> bool:
    return a >= b


def _cmp_lt(a: float, b: float) -> bool:
    return a < b


def _cmp_lte(a: float, b: float) -> bool:
    return a <= b


def _cmp_eq(a: float, b: float) -> bool:
    return a == b


def _eval_row_count(
    payload: dict[str, Any], spec: RowCountCondition
) -> bool:
    """Evaluate a row_count condition against a payload."""
    raw = payload.get("row_count", _MISSING)
    if raw is _MISSING:
        return False
    if not isinstance(raw, (int, float)) or isinstance(raw, bool):
        return False
    return _ROW_COUNT_COMPARATORS[spec.op](raw, spec.value)


def _eval_pii_columns(
    payload: dict[str, Any], spec: PiiColumnsCondition
) -> bool:
    """Evaluate a pii_columns condition against a payload."""
    raw_columns = payload.get("columns", _MISSING)
    if raw_columns is _MISSING or not isinstance(raw_columns, list):
        return False
    # Non-string items silently skipped — graceful non-match per spec
    lowered = frozenset(item.lower() for item in raw_columns if isinstance(item, str))
    if spec.mode == "contains_any":
        return bool(lowered & spec.values)
    return spec.values <= lowered  # contains_all: frozenset subset check


def _apply_payload_contains_regex(
    action: Action,
    spec: SpecializedConditionValue,
    stats: PolicyEvaluationStats | None = None,
) -> bool:
    """Adapter: evaluate payload_contains_regex against an action."""
    return _eval_payload_contains_regex(action.payload, spec, stats=stats)  # type: ignore[arg-type]


def _apply_row_count(
    action: Action,
    spec: SpecializedConditionValue,
    stats: PolicyEvaluationStats | None = None,
) -> bool:
    """Adapter: evaluate row_count against an action."""
    _ = stats
    return _eval_row_count(action.payload, spec)  # type: ignore[arg-type]


def _apply_pii_columns(
    action: Action,
    spec: SpecializedConditionValue,
    stats: PolicyEvaluationStats | None = None,
) -> bool:
    """Adapter: evaluate pii_columns against an action."""
    _ = stats
    return _eval_pii_columns(action.payload, spec)  # type: ignore[arg-type]


# --- Specialized condition registries ---

_ROW_COUNT_COMPARATORS: MappingProxyType[str, Callable[[float, float], bool]] = MappingProxyType(
    {
        "gt":  _cmp_gt,
        "gte": _cmp_gte,
        "lt":  _cmp_lt,
        "lte": _cmp_lte,
        "eq":  _cmp_eq,
    }
)

_SPECIALIZED_CONDITION_PARSERS: MappingProxyType[
    str,
    Callable[[str, Any, str, dict[str, SpecializedConditionValue]], None],
] = MappingProxyType(
    {
        "payload_contains_regex": _parse_payload_contains_regex,
        "row_count": _parse_row_count,
        "pii_columns": _parse_pii_columns,
    }
)

_SPECIALIZED_CONDITION_EVALUATORS: MappingProxyType[
    str,
    Callable[[Action, SpecializedConditionValue, PolicyEvaluationStats | None], bool],
] = MappingProxyType(
    {
        "payload_contains_regex": _apply_payload_contains_regex,
        "row_count": _apply_row_count,
        "pii_columns": _apply_pii_columns,
    }
)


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
    """Return True if key is a valid condition field (exact, regex, or specialized)."""
    # Check specialized first: payload_contains_regex ends with _regex but is NOT a
    # traditional regex condition — the ordering here is critical.
    if key in SPECIALIZED_CONDITION_KEYS:
        return True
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
    return validate_non_empty_string(field_name, value, PolicyValidationError)


def _resolve_payload_path(payload: Any, path: str) -> Any:
    """Resolve a dot-separated path into a payload dict, returning _MISSING if absent."""
    parts = path.split(".")
    if len(parts) > MAX_PAYLOAD_PATH_DEPTH:
        return _MISSING
    current: Any = payload
    for part in parts:
        if not isinstance(current, (dict, MappingProxyType)):
            return _MISSING
        current = current.get(part, _MISSING)
        if current is _MISSING:
            return _MISSING
    return current


def _values_equal(actual: Any, expected: Any) -> bool:
    """Compare actual and expected condition values using strict equality."""
    return actual == expected


def _matches_rule(  # pylint: disable=too-many-branches
    action: Action,
    rule: PolicyRule,
    *,
    stats: PolicyEvaluationStats | None,
) -> bool:
    """Return True if all rule conditions (exact, regex, and specialized) match the action."""
    if stats is not None:
        stats.rules_evaluated += 1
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
    for key, spec in rule.specialized_conditions.items():
        matched = _SPECIALIZED_CONDITION_EVALUATORS[key](action, spec, stats)
        if not matched:
            return False
    return True
