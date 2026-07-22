"""Canonical execution status transition matrix — the single static authority
for which execution status changes are permitted.

This module is pure (no I/O, no wall-clock reads) and is the ONLY definition of
the allowed-transition graph. The service layer
(voscus.db.execution_service.ExecutionService) enforces it via
validate_transition() before any compare-and-swap update; nothing else may
change an execution's status. See docs/execution-state-machine.md.
"""

from __future__ import annotations

from types import MappingProxyType

from voscus.domain_model.common import ExecutionTransitionError
from voscus.domain_model.enums import ExecutionStatus

__all__ = ["ALLOWED_EXECUTION_TRANSITIONS", "is_allowed_transition", "validate_transition"]

_S = ExecutionStatus

# Every edge in the execution state machine. Anything not listed is forbidden.
# Notable design points (see docs/execution-state-machine.md):
#   - No AUTHORIZED -> TIMED_OUT: timeout uncertainty exists only once execution
#     has begun (EXECUTING).
#   - EXECUTING -> CANCELLED is in the graph, but the ONLY service path to it is
#     confirm_execution_cancelled() with positive executor confirmation; a local
#     cancellation request cannot cancel a dispatched operation.
#   - Terminal states (SUCCEEDED/FAILED/CANCELLED) have no outgoing edges; a
#     retry is a NEW Execution, never a reset.
#   - TIMED_OUT/UNKNOWN are reconciliation states; they resolve only to the
#     confirmed outcomes below (UNKNOWN staying UNKNOWN is not a transition — it
#     is a no-status-change reconciliation attempt handled by the service).
ALLOWED_EXECUTION_TRANSITIONS: MappingProxyType[ExecutionStatus, frozenset[ExecutionStatus]] = (
    MappingProxyType(
        {
            _S.PENDING: frozenset({_S.AUTHORIZED, _S.FAILED, _S.CANCELLED}),
            _S.AUTHORIZED: frozenset({_S.EXECUTING, _S.FAILED, _S.CANCELLED}),
            _S.EXECUTING: frozenset(
                {_S.SUCCEEDED, _S.FAILED, _S.CANCELLED, _S.TIMED_OUT, _S.UNKNOWN}
            ),
            _S.TIMED_OUT: frozenset({_S.SUCCEEDED, _S.FAILED, _S.UNKNOWN}),
            _S.UNKNOWN: frozenset({_S.SUCCEEDED, _S.FAILED}),
            _S.SUCCEEDED: frozenset(),
            _S.FAILED: frozenset(),
            _S.CANCELLED: frozenset(),
        }
    )
)


def is_allowed_transition(current: ExecutionStatus, target: ExecutionStatus) -> bool:
    """Return True if current -> target is a permitted execution transition."""
    return target in ALLOWED_EXECUTION_TRANSITIONS[current]


def validate_transition(current: ExecutionStatus, target: ExecutionStatus) -> None:
    """Raise ExecutionTransitionError unless current -> target is permitted."""
    if not isinstance(current, ExecutionStatus) or not isinstance(target, ExecutionStatus):
        raise ExecutionTransitionError(
            "transition endpoints must be ExecutionStatus values, got "
            f"{type(current).__name__!r} -> {type(target).__name__!r}"
        )
    if not is_allowed_transition(current, target):
        raise ExecutionTransitionError(
            f"transition {current.value!r} -> {target.value!r} is not permitted"
        )
