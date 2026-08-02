"""Typed runtime errors mirroring the SDK's execution/approval vocabulary (D5).

The agent runtime is server-side and never imports ``voscus_sdk`` (boundary
rule). It defines its own small error surface with stable ``code`` strings that
mirror the SDK's outcome vocabulary. These wrap, never replace, the connectors'
own typed errors (which continue to propagate for structural rejections).
"""

from __future__ import annotations

from typing import Any

__all__ = [
    "AgentRuntimeError",
    "ApprovalPendingError",
    "ApprovalNotRequiredError",
    "ExecutionBlockedError",
    "ExecutionRejectedError",
    "ExecutionExpiredError",
    "ExecutionCancelledError",
    "ExecutionTimedOutError",
    "OperationKeyRequiredError",
    "OperationInProgressError",
    "OperationOutcomeUnknownError",
]


class AgentRuntimeError(ValueError):
    """Base class for agent-runtime coordination failures.

    Carries a stable ``code`` and optional linkage ids for reconciliation; the
    public ``message`` never contains secrets or raw connector output.
    """

    code: str = "agent_runtime_error"
    _default_message = "The guarded operation could not be completed."

    def __init__(  # pylint: disable=too-many-arguments
        self,
        message: str | None = None,
        *,
        decision: str | None = None,
        action_id: str | None = None,
        decision_id: str | None = None,
        approval_id: str | None = None,
        detail: str | None = None,
    ) -> None:
        self.message = message or self._default_message
        self.decision = decision
        # action_id rides along so a facade catching this can write REAL audit
        # linkage. Without it the facade knew the decision but not the action,
        # and its audit events fell back to action_id=None even though a
        # canonical action existed (audit Gate 1 item 5).
        self.action_id = action_id
        self.decision_id = decision_id
        self.approval_id = approval_id
        self.detail = detail
        super().__init__(self.message)


class ExecutionBlockedError(AgentRuntimeError):
    """The decision was BLOCK; the operation was never executed."""

    code = "execution_blocked"
    _default_message = "The operation is blocked by policy and was not executed."

    def __init__(
        self, message: str | None = None, *, assessment: object | None = None, **kwargs: Any
    ) -> None:
        self.assessment = assessment
        super().__init__(message, **kwargs)


class ApprovalPendingError(AgentRuntimeError):
    """ESCALATE, raised instead of waiting: an approval is now pending.

    Carries the PERSISTED ``approval_id`` an operator must resolve, so the
    caller can re-invoke the same operation with it. The connector's own
    ``assessment`` rides along unchanged so a facade can finish its
    connector-level audit without re-running preflight.

    This is what keeps ESCALATE non-blocking for the guarded facades: their
    contract has always been "raise immediately", and ``approval_timeout``
    (300 s by default) would otherwise turn every escalation into a five-minute
    hang.

    Distinct from ``voscus.db.errors.ApprovalRequiredError`` (code
    ``approval_required``, HTTP 409), which means an execution row was claimed
    without an approved approval. This one means the decision escalated and the
    approval to resolve is named here.
    """

    code = "approval_pending"
    _default_message = "This operation requires approval before it can run."

    def __init__(
        self, message: str | None = None, *, assessment: object | None = None, **kwargs: Any
    ) -> None:
        self.assessment = assessment
        super().__init__(message, **kwargs)


class ApprovalNotRequiredError(AgentRuntimeError):
    """An ``approval_id`` was presented for an operation that no longer escalates.

    Fail closed rather than guess. Spending an approval on a decision that is
    not the ESCALATE it was granted for would record an approver capability
    against a decision nobody escalated; silently ignoring the ``approval_id``
    would execute under different authority than the caller asked for. The
    caller re-invokes without an ``approval_id`` if that is what they meant.
    """

    code = "approval_not_required"
    _default_message = (
        "This operation no longer requires approval; re-invoke it without an approval_id."
    )


class ExecutionRejectedError(AgentRuntimeError):
    """An escalated operation's approval was rejected."""

    code = "execution_rejected"
    _default_message = "The operation's approval was rejected; it was not executed."


class ExecutionExpiredError(AgentRuntimeError):
    """An escalated operation's approval expired (server-side)."""

    code = "execution_expired"
    _default_message = "The operation's approval expired; it was not executed."


class ExecutionCancelledError(AgentRuntimeError):
    """An escalated operation's approval was cancelled."""

    code = "execution_cancelled"
    _default_message = "The operation's approval was cancelled; it was not executed."


class ExecutionTimedOutError(AgentRuntimeError):
    """The approval wait exceeded its deadline (no server decision in time)."""

    code = "execution_timed_out"
    _default_message = "The approval was not resolved within the deadline."


class OperationKeyRequiredError(AgentRuntimeError):
    """A mutation reached the runtime without a caller-owned operation key."""

    code = "operation_key_required"
    _default_message = "A non-empty caller-supplied operation key is required."


class OperationInProgressError(AgentRuntimeError):
    """Another live fenced owner is processing this operation key."""

    code = "operation_in_progress"
    _default_message = "This operation is already in progress."


class OperationOutcomeUnknownError(AgentRuntimeError):
    """The operation may have dispatched and must be reconciled, never retried."""

    code = "operation_outcome_unknown"
    _default_message = "This operation has an unknown outcome and requires reconciliation."
