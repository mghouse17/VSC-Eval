"""Voscus agent runtime — in-process governed execution coordinator (Phase 2).

Wires the shipped ``guarded_files`` and ``guarded_shell`` connectors into one
governed loop: for every operation it requests + persists a decision, respects it
(ALLOW/WARN execute, ESCALATE waits for approval, BLOCK aborts), reports the
execution through ``ExecutionService``, and links decision → approval → execution
→ result in the shared tamper-evident audit chain. It reuses all Phase 0–2
infrastructure and introduces no second decision engine, approval system,
execution engine, or audit pipeline. Server-side: it never imports ``voscus_sdk``.
"""

from __future__ import annotations

from voscus.agent_runtime.approval_waiter import ApprovalWaiter
from voscus.agent_runtime.connectors import (
    FilesystemRuntimeConnector,
    RuntimeConnector,
    ShellRuntimeConnector,
)
from voscus.agent_runtime.errors import (
    AgentRuntimeError,
    ApprovalNotRequiredError,
    ApprovalPendingError,
    ExecutionBlockedError,
    ExecutionCancelledError,
    ExecutionExpiredError,
    ExecutionRejectedError,
    ExecutionTimedOutError,
    OperationInProgressError,
    OperationKeyRequiredError,
    OperationOutcomeUnknownError,
)
from voscus.agent_runtime.models import (
    AgentActionResult,
    EvaluatedStage,
    RuntimeContext,
)
from voscus.agent_runtime.runtime import AgentRuntime

__all__ = [
    "AgentRuntime",
    "RuntimeContext",
    "EvaluatedStage",
    "AgentActionResult",
    "ApprovalWaiter",
    "RuntimeConnector",
    "FilesystemRuntimeConnector",
    "ShellRuntimeConnector",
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
