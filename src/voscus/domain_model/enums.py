"""Centralized enum vocabulary for the Voscus Phase 1 canonical domain model.

This is the single source of truth for every bounded-vocabulary field on
Project, Session, Run, Action, Decision, Approval, and Execution. Per
docs/domain-model.md, no other module may define a competing enum or scatter
equivalent string literals for these concepts.

Where a Phase 0 engine enum already exists for a concept (action type,
execution scope, reversibility difficulty, decision outcome), it is
RE-EXPORTED here rather than redefined, so there is exactly one definition in
the whole codebase. Redefining them with different members would silently
fork the vocabulary the engine already enforces — exactly what
docs/domain-model.md and the Phase 1 task brief prohibit.
"""

from __future__ import annotations

from enum import Enum

# --- Re-exported Phase 0 engine enums (canonical elsewhere; not redefined) ---
# pylint: disable=useless-import-alias
# The "as X" (re-exporting under its own name) is deliberate, not redundant:
# it is the standard explicit-re-export idiom, documenting at the import site
# that ActionType/ExecutionScope/ReversibilityDifficulty are intentionally
# NOT redefined here — this module only ever imports them to pass through.
from voscus.engine.types import ActionType as ActionType
from voscus.engine.types import ExecutionScope as ExecutionScope
from voscus.engine.types import FinalDecision as DecisionOutcome
from voscus.engine.types import ReversibilityDifficulty as ReversibilityDifficulty

__all__ = [
    "ActionType",
    "ExecutionScope",
    "ReversibilityDifficulty",
    "DecisionOutcome",
    "ActorType",
    "ProjectStatus",
    "SessionStatus",
    "RunStatus",
    "ApprovalStatus",
    "ExecutionStatus",
    "TERMINAL_RUN_STATUSES",
    "TERMINAL_APPROVAL_STATUSES",
    "TERMINAL_EXECUTION_STATUSES",
]


class ActorType(str, Enum):
    """Who or what is acting. Identical vocabulary to the existing
    audit_log.actor_type CHECK constraint (voscus.db.store._VALID_ACTOR_TYPE) —
    reusing the same four values keeps the canonical Actor consistent with
    Phase 0's audit trail rather than introducing a second, competing set."""

    AGENT = "agent"
    HUMAN = "human"
    SYSTEM = "system"
    ADMIN = "admin"


class ProjectStatus(str, Enum):
    """Lifecycle status of a Project. See docs/domain-model.md for the
    state-transition table."""

    ACTIVE = "active"
    ARCHIVED = "archived"


class SessionStatus(str, Enum):
    """Lifecycle status of a Session."""

    ACTIVE = "active"
    ENDED = "ended"
    EXPIRED = "expired"


class RunStatus(str, Enum):
    """Lifecycle status of a Run."""

    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"


TERMINAL_RUN_STATUSES: frozenset[RunStatus] = frozenset(
    {RunStatus.SUCCEEDED, RunStatus.FAILED, RunStatus.CANCELLED, RunStatus.TIMED_OUT}
)


class ApprovalStatus(str, Enum):
    """Lifecycle status of an Approval.

    Extends Phase 0's escalations.status CHECK vocabulary
    (pending/approved/rejected/cancelled) with EXPIRED — see migration
    007_approval_envelope.sql and docs/domain-model.md "Approval Expiry".
    """

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


TERMINAL_APPROVAL_STATUSES: frozenset[ApprovalStatus] = frozenset(
    {
        ApprovalStatus.APPROVED,
        ApprovalStatus.REJECTED,
        ApprovalStatus.EXPIRED,
        ApprovalStatus.CANCELLED,
    }
)


class ExecutionStatus(str, Enum):
    """Lifecycle status of an Execution attempt."""

    PENDING = "pending"
    STARTED = "started"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"
    UNKNOWN = "unknown"


TERMINAL_EXECUTION_STATUSES: frozenset[ExecutionStatus] = frozenset(
    {
        ExecutionStatus.SUCCEEDED,
        ExecutionStatus.FAILED,
        ExecutionStatus.CANCELLED,
        ExecutionStatus.TIMED_OUT,
        ExecutionStatus.UNKNOWN,
    }
)
