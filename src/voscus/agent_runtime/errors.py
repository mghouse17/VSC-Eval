"""Typed runtime errors mirroring the SDK's execution/approval vocabulary (D5).

The agent runtime is server-side and never imports ``voscus_sdk`` (boundary
rule). It defines its own small error surface with stable ``code`` strings that
mirror the SDK's outcome vocabulary. These wrap, never replace, the connectors'
own typed errors (which continue to propagate for structural rejections).
"""

from __future__ import annotations

__all__ = [
    "AgentRuntimeError",
    "ExecutionBlockedError",
    "ExecutionRejectedError",
    "ExecutionExpiredError",
    "ExecutionCancelledError",
    "ExecutionTimedOutError",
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
        decision_id: str | None = None,
        approval_id: str | None = None,
        detail: str | None = None,
    ) -> None:
        self.message = message or self._default_message
        self.decision = decision
        self.decision_id = decision_id
        self.approval_id = approval_id
        self.detail = detail
        super().__init__(self.message)


class ExecutionBlockedError(AgentRuntimeError):
    """The decision was BLOCK; the operation was never executed."""

    code = "execution_blocked"
    _default_message = "The operation is blocked by policy and was not executed."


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
