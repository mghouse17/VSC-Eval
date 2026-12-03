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
    "AuthorizationDisposition",
    "ActionOrigin",
    "ActorType",
    "ProjectStatus",
    "SessionStatus",
    "RunStatus",
    "ApprovalStatus",
    "ExecutionStatus",
    "TERMINAL_SESSION_STATUSES",
    "TERMINAL_RUN_STATUSES",
    "TERMINAL_APPROVAL_STATUSES",
    "TERMINAL_EXECUTION_STATUSES",
    "NON_TERMINAL_RUN_STATUSES",
    "NON_TERMINAL_EXECUTION_STATUSES",
    "RECONCILABLE_EXECUTION_STATUSES",
    "RETRYABLE_EXECUTION_STATUSES",
]


class AuthorizationDisposition(str, Enum):
    """The execution layer's three-valued authorization disposition, derived
    deterministically from the engine's four-valued Decision outcome.

    The Phase 0 deterministic engine keeps its own vocabulary
    (ALLOW/WARN/ESCALATE/BLOCK, see DecisionOutcome) unchanged. The execution
    state machine never consumes that vocabulary directly — it consumes only
    this disposition, computed by voscus.domain_model.relationships.
    authorization_disposition():

        ALLOW    -> ALLOW      (execute automatically, no Approval)
        WARN     -> ALLOW      (execute automatically; warnings/reason codes
                               /evidence remain attached to the immutable
                               Decision and the audit trail)
        ESCALATE -> ESCALATE   (execute only with a matching, APPROVED,
                               unexpired Approval)
        BLOCK    -> DENY       (never authorized to execute)
    """

    ALLOW = "ALLOW"
    ESCALATE = "ESCALATE"
    DENY = "DENY"


class ActorType(str, Enum):
    """Who or what is acting. Identical vocabulary to the existing
    audit_log.actor_type CHECK constraint (voscus.db.store._VALID_ACTOR_TYPE) —
    reusing the same four values keeps the canonical Actor consistent with
    Phase 0's audit trail rather than introducing a second, competing set."""

    AGENT = "agent"
    HUMAN = "human"
    SYSTEM = "system"
    ADMIN = "admin"


class ActionOrigin(str, Enum):
    """WHICH KIND OF SYSTEM initiated an Action — origin, never identity.

    Deliberately distinct from :class:`ActorType`, and both are stored.
    ``ActorRef`` records *who*; this records *which origin path*. Neither is
    derivable from the other: three separate origins here (``POLICY_SYSTEM``,
    ``RECOVERY_SYSTEM``, ``CONNECTOR``) all present as ``actor_type="system"``,
    which is exactly why the coarser field cannot answer provenance questions.

    Never store an agent id, operator id, or principal here — that is
    ``ActorRef.actor_id``. Correct::

        initiated_by = ActionOrigin.AGENT
        actor.actor_id = "agent-123"

    Also distinct from ``Run.initiated_by``, which despite the shared name holds
    an actor id rather than an origin class. See docs/phase2-scope.md 10.4.
    """

    AGENT = "agent"
    OPERATOR = "operator"
    POLICY_SYSTEM = "policy_system"
    RECOVERY_SYSTEM = "recovery_system"
    CONNECTOR = "connector"
    EXTERNAL_API = "external_api"


class ProjectStatus(str, Enum):
    """Lifecycle status of a Project. See docs/domain-model.md for the
    state-transition table."""

    ACTIVE = "active"
    ARCHIVED = "archived"


class SessionStatus(str, Enum):
    """Lifecycle status of a Session.

    Extends Phase 1's original active/ended/expired vocabulary — see migration
    027_session_status_vocabulary.sql. ``ended`` is retired in favor of
    ``COMPLETED`` (existing rows are rewritten by the migration); ``PENDING``
    is reserved for a future created-but-not-yet-active flow and is not
    produced by any code path today.
    """

    PENDING = "pending"
    ACTIVE = "active"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    EXPIRED = "expired"


TERMINAL_SESSION_STATUSES: frozenset[SessionStatus] = frozenset(
    {SessionStatus.COMPLETED, SessionStatus.FAILED, SessionStatus.CANCELLED,
     SessionStatus.EXPIRED}
)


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

# The complement, DERIVED rather than typed out. A Run reserved as PENDING is as
# unfinished as a RUNNING one, and deriving the set means a future RunStatus
# member is open by default -- the fail-closed direction for the guards and
# counts that consume it.
NON_TERMINAL_RUN_STATUSES: frozenset[RunStatus] = (
    frozenset(RunStatus) - TERMINAL_RUN_STATUSES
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
    """Lifecycle status of an Execution attempt.

    See docs/execution-state-machine.md for the full transition graph,
    per-state semantics, and the one-authoritative-operation-per-edge rule
    enforced by voscus.db.execution_service.ExecutionService.
    """

    PENDING = "pending"
    AUTHORIZED = "authorized"
    EXECUTING = "executing"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"
    UNKNOWN = "unknown"


# Terminal: no transition out. A retry is a NEW Execution, never a reset.
TERMINAL_EXECUTION_STATUSES: frozenset[ExecutionStatus] = frozenset(
    {
        ExecutionStatus.SUCCEEDED,
        ExecutionStatus.FAILED,
        ExecutionStatus.CANCELLED,
    }
)

# The complement, derived for the same reason as NON_TERMINAL_RUN_STATUSES.
# TIMED_OUT and UNKNOWN are in here: they are unresolved, not finished, so a
# consumer asking "is anything still open?" must treat them as open.
NON_TERMINAL_EXECUTION_STATUSES: frozenset[ExecutionStatus] = (
    frozenset(ExecutionStatus) - TERMINAL_EXECUTION_STATUSES
)

# Unresolved outcomes that reconciliation may later resolve (never treated as
# success). TIMED_OUT/UNKNOWN are NOT terminal and NOT retryable — an uncertain
# outcome must be reconciled to SUCCEEDED/FAILED first.
RECONCILABLE_EXECUTION_STATUSES: frozenset[ExecutionStatus] = frozenset(
    {ExecutionStatus.TIMED_OUT, ExecutionStatus.UNKNOWN}
)

# Only these terminal statuses may seed a retry (a new Execution). SUCCEEDED is
# never retried; TIMED_OUT/UNKNOWN must be reconciled first.
RETRYABLE_EXECUTION_STATUSES: frozenset[ExecutionStatus] = frozenset(
    {ExecutionStatus.FAILED, ExecutionStatus.CANCELLED}
)
