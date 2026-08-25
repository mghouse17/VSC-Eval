"""Canonical Project and Session status transition matrices.

The single static authority for which Project and Session status changes are
permitted, mirroring what
:mod:`voscus.domain_model.execution_transitions` already does for Executions.
This module is pure (no I/O, no wall-clock reads); the service layer
(:class:`voscus.db.lifecycle_service.SessionRunLifecycleService`,
:class:`voscus.db.project_service.ProjectService`) enforces it before any
update, and nothing else may change either status.

Two things this module deliberately does NOT model:

**Replay.** A repeated request carrying the same idempotency key is not a
transition at all -- it returns already-committed state. The service checks for
an exact replay BEFORE consulting these matrices, so ``completed -> completed``
being absent here does not make a genuine replay fail. See
docs/phase2-scope.md "Replay is identified by key, never by resulting status".

**Evidence.** Whether a terminal Session carries the summary its outcome
requires is a separate rule with a separate error class, because a missing
required field is a malformed request (400) rather than a lifecycle conflict
(409).
"""

from __future__ import annotations

from types import MappingProxyType

from voscus.domain_model.common import LifecycleError
from voscus.domain_model.enums import ProjectStatus, SessionStatus

__all__ = [
    "ALLOWED_PROJECT_TRANSITIONS",
    "ALLOWED_SESSION_TRANSITIONS",
    "is_allowed_project_transition",
    "is_allowed_session_transition",
    "validate_project_transition",
    "validate_session_transition",
]

_P = ProjectStatus
_S = SessionStatus

# Archiving is retention, not deletion (docs/domain-model.md 15.1). There is no
# edge out of ARCHIVED: un-archiving would silently re-admit new Sessions to a
# Project whose history was closed. Migration 039 enforces the same rule
# structurally, so direct SQL cannot do what this table forbids.
ALLOWED_PROJECT_TRANSITIONS: MappingProxyType[ProjectStatus, frozenset[ProjectStatus]] = (
    MappingProxyType(
        {
            _P.ACTIVE: frozenset({_P.ARCHIVED}),
            _P.ARCHIVED: frozenset(),
        }
    )
)

# Every edge in the Session state machine. Anything not listed is forbidden --
# including a terminal state to ITSELF, which is a new request re-asserting a
# settled outcome, not a transition (see the module docstring on replay).
#
#   - PENDING has NO outgoing edge. PENDING remains a legal compatibility
#     value. Migration 027 did not convert migrated records to PENDING, and no
#     managed Phase 2 lifecycle writer emits it. Readers must continue to accept
#     it, but it has no modeled outgoing transition.
#
#     Note what is NOT claimed: that the value is unreachable. The persistence
#     primitive domain_store.insert_session accepts it deliberately, so fixtures
#     and historical records can carry it (docs/phase2-scope.md 7), and
#     test_a_pending_session_stays_readable_through_the_agent_surface depends on
#     exactly that. A PENDING -> ACTIVE edge is still declined, because it would
#     mean inventing an activation surface for a state no managed writer
#     produces and reopening the no-reopen rule (docs/domain-model.md 15.2).
#   - Terminal states have no outgoing edges. A Session is never reopened; a new
#     Session is created instead.
ALLOWED_SESSION_TRANSITIONS: MappingProxyType[SessionStatus, frozenset[SessionStatus]] = (
    MappingProxyType(
        {
            _S.PENDING: frozenset(),
            _S.ACTIVE: frozenset(
                {_S.COMPLETED, _S.FAILED, _S.CANCELLED, _S.EXPIRED}
            ),
            _S.COMPLETED: frozenset(),
            _S.FAILED: frozenset(),
            _S.CANCELLED: frozenset(),
            _S.EXPIRED: frozenset(),
        }
    )
)


def is_allowed_project_transition(current: ProjectStatus, target: ProjectStatus) -> bool:
    """Return True if current -> target is a permitted Project transition."""
    return target in ALLOWED_PROJECT_TRANSITIONS[current]


def is_allowed_session_transition(current: SessionStatus, target: SessionStatus) -> bool:
    """Return True if current -> target is a permitted Session transition."""
    return target in ALLOWED_SESSION_TRANSITIONS[current]


def validate_project_transition(current: ProjectStatus, target: ProjectStatus) -> None:
    """Raise LifecycleError unless current -> target is permitted."""
    if not isinstance(current, ProjectStatus) or not isinstance(target, ProjectStatus):
        raise LifecycleError(
            "transition endpoints must be ProjectStatus values, got "
            f"{type(current).__name__!r} -> {type(target).__name__!r}"
        )
    if not is_allowed_project_transition(current, target):
        raise LifecycleError(
            f"project transition {current.value!r} -> {target.value!r} is not permitted"
        )


def validate_session_transition(current: SessionStatus, target: SessionStatus) -> None:
    """Raise LifecycleError unless current -> target is permitted."""
    if not isinstance(current, SessionStatus) or not isinstance(target, SessionStatus):
        raise LifecycleError(
            "transition endpoints must be SessionStatus values, got "
            f"{type(current).__name__!r} -> {type(target).__name__!r}"
        )
    if not is_allowed_session_transition(current, target):
        raise LifecycleError(
            f"session transition {current.value!r} -> {target.value!r} is not permitted"
        )
