"""Universal type enums and field-set constants for the Voscus action schema."""

from __future__ import annotations

from enum import Enum


class ActionType(str, Enum):
    """Universal action categories for normalizing connector-specific operations."""

    CODE_WRITE = "code_write"
    CONFIG_CHANGE = "config_change"
    DATA_ACCESS = "data_access"
    DATA_MUTATE = "data_mutate"
    PERMISSION_GRANT = "permission_grant"
    GOVERNANCE_DECISION = "governance_decision"


class ExecutionScope(str, Enum):
    """Blast radius of an action, used for risk scoring and policy evaluation."""

    LOCAL = "local"
    REPOSITORY = "repository"
    TENANT = "tenant"
    PRODUCTION = "production"
    ORGANIZATION = "organization"
    GLOBAL = "global"


class ReversibilityDifficulty(str, Enum):
    """Expected difficulty of reversing an action."""

    EASY = "easy"
    MEDIUM = "medium"
    HARD = "hard"
    IRREVERSIBLE = "irreversible"


ALLOWED_ACTION_TYPES = frozenset(t.value for t in ActionType)
ALLOWED_EXECUTION_SCOPES = frozenset(t.value for t in ExecutionScope)
ALLOWED_REVERSIBILITY_DIFFICULTIES = frozenset(t.value for t in ReversibilityDifficulty)

ACTION_FIELDS = frozenset(
    {
        "id",
        "timestamp",
        "agent_id",
        "action_type",
        "execution_scope",
        "target_system",
        "target_resource",
        "context",
        "permissions",
        "reversibility",
        "payload",
    }
)

CONTEXT_FIELDS = frozenset({"goal", "plan", "environment"})
PERMISSIONS_FIELDS = frozenset({"roles", "can_override", "requires_approval"})
REVERSIBILITY_FIELDS = frozenset({"is_reversible", "difficulty", "time_estimate"})
NORMALIZABLE_ACTION_FIELDS = ACTION_FIELDS - {"id", "timestamp"}


class ActionValidationError(ValueError):
    """Raised when an action does not match the universal action schema."""


class PolicyDecision(str, Enum):
    """Outcome of evaluating a policy set against an action."""

    ALLOW = "ALLOW"
    WARN = "WARN"
    ESCALATE = "ESCALATE"
    BLOCK = "BLOCK"


class FinalDecision(str, Enum):
    """Final execution decision produced by the decision engine.

    Combines policy evaluation and risk scoring into a single actionable verdict.
    Distinct from PolicyDecision — policy decisions are inputs to the engine;
    final decisions are the engine's output.
    """

    ALLOW = "ALLOW"
    WARN = "WARN"
    ESCALATE = "ESCALATE"
    BLOCK = "BLOCK"
    # Deprecated alias — remove after one release cycle. Serialises as "ESCALATE".
    REQUIRE_APPROVAL = "ESCALATE"
