"""Exceptions for the voscus approvals CLI and service layer.

Kept separate from voscus.db.store.DatabaseError: approval-domain conflicts
(not found, already resolved, invalid input) map to CLI exit code 2 and must
never be confused with infrastructure-level failures (DatabaseError,
sqlite3.Error), which map to exit code 1.
"""

from __future__ import annotations

# Re-export the canonical ExecutionTransitionError (defined once in the domain
# layer) so db-layer callers can import it alongside the execution-service errors
# below without a second, drifting definition.
from voscus.domain_model.common import ExecutionTransitionError

__all__ = [
    "ApprovalError",
    "ApprovalNotFoundError",
    "ApprovalAlreadyResolvedError",
    "ApprovalValidationError",
    "DatabaseConfigurationError",
    "AuditValidationError",
    "ExecutionTransitionError",
    "ExecutionStaleStateError",
    "ExecutionServiceError",
    "ExecutionNotFoundError",
    "ExecutionNotAuthorizedError",
    "ApprovalRequiredError",
    "ApprovalExpiredError",
    "ReauthorizationRequiredError",
    "IdempotencyConflictError",
    "ExecutionAttemptConflictError",
    "ExecutionLeaseError",
    "ExecutionLeaseBusyError",
    "ExecutionLeaseFencedError",
    "ExecutionDeadlineExceededError",
    "ExecutionOutcomeUnknownError",
    "HierarchyError",
    "HierarchyIncompleteError",
    "HierarchyMismatchError",
    "HierarchyReparentError",
    "TerminalLifecycleLinkError",
    "RelationshipError",
    "RelationshipConflictError",
    "RelationshipMultiplicityError",
    "RelationshipCycleError",
    "RelationshipMembershipError",
]


class ApprovalError(Exception):
    """Base for approval-domain errors. Maps to CLI exit code 2."""


class ApprovalNotFoundError(ApprovalError):
    """No approval exists for the given approval_id."""


class ApprovalAlreadyResolvedError(ApprovalError):
    """The approval has already transitioned out of 'pending'.

    Carries the current terminal ``status`` (when known) so callers can implement
    idempotent-replay semantics (a repeat resolution matching the existing outcome
    is a success, not a conflict).
    """

    def __init__(self, message: str = "", *, status: str | None = None) -> None:
        super().__init__(message)
        self.status = status


class ApprovalValidationError(ApprovalError):
    """Caller-supplied input (approval_id, outcome, reason, reviewed_by, limit) is invalid."""


class DatabaseConfigurationError(Exception):
    """The database could not be opened or is not on a compatible schema.

    Deliberately NOT an ApprovalError/AuditValidationError — this is an
    infrastructure/operational failure, not a domain-level conflict, and
    maps to CLI exit code 1. Shared by both the approvals and audit CLIs.
    """


class AuditValidationError(Exception):
    """Caller-supplied audit filter input (agent_id, action_type, decision,
    since, limit) is invalid. Maps to CLI exit code 2.

    Deliberately NOT related to ApprovalError — a different domain.
    """


# ---------------------------------------------------------------------------
# Execution state-machine service errors
# ---------------------------------------------------------------------------
#
# Each carries a stable ``code`` (class attribute) so the future execution HTTP
# API / SDK can map it to a machine-readable error code without re-deriving one.
# ExecutionTransitionError (re-exported at the top of this module) is the
# distinct "transition not permitted / stale compare-and-swap" case.


class ExecutionServiceError(Exception):
    """Base for execution-service domain errors. Carries a stable ``code``."""

    code: str = "execution_error"


class ExecutionNotFoundError(ExecutionServiceError):
    """No Execution exists for the given execution_id (distinct from a stale
    compare-and-swap, which raises ExecutionTransitionError)."""

    code = "execution_not_found"


class ExecutionNotAuthorizedError(ExecutionServiceError):
    """Authorization (PENDING -> AUTHORIZED) failed: the Decision disposition is
    DENY, an ALLOW execution carried an Approval, or a relationship/reference
    check failed."""

    code = "execution_not_authorized"


class ApprovalRequiredError(ExecutionServiceError):
    """An ESCALATE execution has no APPROVED Approval available."""

    code = "approval_required"


class ApprovalExpiredError(ExecutionServiceError):
    """The Approval authorizing an ESCALATE execution has expired."""

    code = "approval_expired"


class ReauthorizationRequiredError(ExecutionServiceError):
    """A retry of an escalated execution cannot reuse the original authorization
    chain (its Approval expired or became invalid). The caller must obtain a new
    Decision and, where required, a new Approval before creating another
    Execution."""

    code = "reauthorization_required"


class IdempotencyConflictError(ExecutionServiceError):
    """The (project_id, idempotency_key) already maps to an execution created
    from a materially different request (different request fingerprint)."""

    code = "idempotency_conflict"


class ExecutionAttemptConflictError(ExecutionServiceError):
    """A Decision root or retry parent already has its one permitted attempt."""

    code = "execution_attempt_conflict"


class ExecutionLeaseError(ExecutionServiceError):
    """Base for durable execution-ownership failures."""

    code = "execution_lease_error"


class ExecutionLeaseBusyError(ExecutionLeaseError):
    """A different worker still owns a live execution lease."""

    code = "execution_lease_busy"


class ExecutionLeaseFencedError(ExecutionLeaseError):
    """A stale, expired, or replaced owner attempted to mutate execution state."""

    code = "execution_lease_fenced"


class ExecutionDeadlineExceededError(ExecutionLeaseError):
    """The absolute execution deadline prevents ownership or more work."""

    code = "execution_deadline_exceeded"


class ExecutionOutcomeUnknownError(ExecutionLeaseError):
    """Possibly-dispatched work cannot be safely reclaimed or redispatched."""

    code = "execution_outcome_unknown"


class ExecutionStaleStateError(ExecutionTransitionError):
    """A compare-and-swap lost: the execution still exists but its persisted
    status changed between load and update, so the transition was rejected.

    A subclass of ExecutionTransitionError (which covers matrix-invalid
    transitions) carrying a distinct stable ``code``, so the HTTP layer can map
    stale-state conflicts separately from ordinary invalid transitions WITHOUT
    inspecting the exception message. A committed rejection audit is written
    before this is raised (see ExecutionService._handle_stale)."""

    code = "stale_execution_state"


# ---------------------------------------------------------------------------
# Phase 2 hierarchy invariants
# ---------------------------------------------------------------------------
#
# An Action (and its Decision) is either wholly outside the Session/Run
# hierarchy or wholly inside it: (NULL, NULL, NULL) or (set, set, set), with
# the three ids belonging to ONE hierarchy, and immutable once written.
# See docs/phase2-scope.md 5.4 and 10.6.
#
# Deliberately NOT reused: LifecycleTransitionError. Lifecycle *state* (is this
# session terminal?) and hierarchy *linkage* (do these ids form one tree?) are
# separate invariants with separate caller fixes, so they must not share a code.
# All three map to HTTP 409.


class HierarchyError(Exception):
    """Base for hierarchy-linkage failures. Carries a stable ``code``."""

    code: str = "hierarchy_error"


class HierarchyIncompleteError(HierarchyError):
    """A partial hierarchy was supplied: some of Project/Session/Run present,
    others missing. Session-only and run-only both land here."""

    code = "incomplete_hierarchy"


class HierarchyMismatchError(HierarchyError):
    """Complete ids were supplied, but they do not belong to one hierarchy.

    Raised ONLY once the caller is authorized for every id involved. An id the
    caller may not access raises the non-disclosing LifecycleNotFoundError
    instead, so this error never reveals the existence of another Project,
    Session, or Run (docs/phase2-scope.md 10.6 D3).
    """

    code = "hierarchy_mismatch"


class HierarchyReparentError(HierarchyError):
    """An already-linked Action or Decision would be moved to a different
    parent, or unlinked. Linkage is write-once; re-requesting the IDENTICAL
    linkage is an idempotent no-op and does not raise."""

    code = "hierarchy_reparenting_conflict"


class TerminalLifecycleLinkError(Exception):
    """A new Action or Decision would be linked into a Session that is no longer
    ACTIVE, or a Run that is no longer RUNNING.

    Deliberately **not** a :class:`HierarchyError`. That family means "these ids
    do not form one valid tree"; this means "the tree is valid but closed". The
    two need different fixes from the caller, which is why
    ``routes.support.hierarchy_conflict_error`` documents lifecycle *state*
    errors as out of its scope.

    Raised by ``domain_store._link_hierarchy`` -- inside the caller's
    transaction -- rather than only by the pre-dispatch
    ``resolve_hierarchy(require_active=True)`` check. The route-level check
    gives a fast client error; this one closes the window between that check and
    the linking commit, which the guarded and gateway paths leave open because
    they link in a LATER transaction than the one they validated in.

    Carries ``code`` purely so every raise site names the surface it reached;
    routes map it to the same ``409 invalid_lifecycle_transition`` the
    pre-dispatch check already produces, so a caller sees one contract whether
    or not it lost the race.
    """

    code = "invalid_lifecycle_transition"


# ---------------------------------------------------------------------------
# Action relationships (PARENT_OF)
# ---------------------------------------------------------------------------
#
# action_relationships is the SOLE authoritative representation of Action
# parentage; there is no actions.parent_action_id. These errors let the
# repository refuse a bad edge deterministically, BEFORE SQLite raises a bare
# IntegrityError -- the DB triggers are a backstop against direct SQL, not the
# thing a caller should ever see. See docs/phase2-scope.md 10.5.


class RelationshipError(Exception):
    """Base for Action-relationship failures. Carries a stable ``code``."""

    code: str = "relationship_error"


class RelationshipMembershipError(RelationshipError):
    """An edge references an Action that is not fully Phase 2 linked, or that
    belongs to a different Project than the relationship.

    Standalone (unlinked) Actions cannot participate in relationships at all:
    they have no Project, so they cannot satisfy the membership invariant.
    """

    code = "relationship_membership_invalid"


class RelationshipMultiplicityError(RelationshipError):
    """A child already has a different parent. PARENT_OF permits at most one."""

    code = "relationship_multiplicity_conflict"


class RelationshipCycleError(RelationshipError):
    """The edge would close a cycle in the PARENT_OF graph."""

    code = "relationship_cycle"


class RelationshipConflictError(RelationshipError):
    """The same edge already exists with a materially different immutable
    assertion -- a different ``created_by`` or different evidence.

    Distinct from an idempotent replay, which succeeds silently. Re-asserting
    an identical edge is a no-op; re-asserting it with different provenance is
    a conflict, never a silent overwrite of the original claim.
    """

    code = "relationship_conflict"
