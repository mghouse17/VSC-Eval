"""Guarded shell capability for Voscus Core.

An optional, in-process capability that mediates external-program execution
(argv-only, ``shell=False``) through the canonical Voscus policy/decision pipeline
and the tamper-evident audit chain. See ``docs/guarded-shell.md`` for the threat
model, guarantees, and limitations.
"""

from __future__ import annotations

from voscus.capabilities import ActorIdentity
from voscus.guarded_shell.authorization import (
    CapabilityRegistry,
    ShellExecutionCapability,
)
from voscus.guarded_shell.config import GuardedShellConfig
from voscus.guarded_shell.errors import (
    AuthorizationAlreadyUsedError,
    AuthorizationExpiredError,
    AuthorizationMismatchError,
    AuthorizationRequiredError,
    CapabilityUnavailableError,
    DangerousEnvironmentError,
    DestructiveCommandError,
    ExecutableNotFoundError,
    ExecutableUntrustedError,
    ExecutionFailedError,
    GuardedShellError,
    GitShellMutationDeniedError,
    InterpreterModeBlockedError,
    InvalidRequestError,
    InvalidStdinError,
    OperationBlockedError,
    PreflightStaleError,
    PrivilegeDeniedError,
    SensitivePathError,
    ShellTimeoutError,
    TerminationUnverifiedError,
    UnsupportedShellBehaviorError,
    WorkspaceEscapeError,
)
from voscus.guarded_shell.models import (
    DriftCoverage,
    DriftResult,
    InterpreterMode,
    NetworkDeclaration,
    ShellActionRequest,
    ShellExecutionResult,
    ShellExecutionState,
    ShellPreflightAssessment,
    ShellPublicOutcome,
    StdinMode,
    StdinPolicy,
    TerminationStatus,
)
from voscus.guarded_shell.service import GuardedShell

__all__ = [
    "GuardedShell",
    "GuardedShellConfig",
    "CapabilityRegistry",
    "ShellExecutionCapability",
    "ActorIdentity",
    "ShellActionRequest",
    "ShellPreflightAssessment",
    "ShellExecutionResult",
    "ShellExecutionState",
    "ShellPublicOutcome",
    "NetworkDeclaration",
    "StdinPolicy",
    "StdinMode",
    "InterpreterMode",
    "TerminationStatus",
    "DriftResult",
    "DriftCoverage",
    # Errors
    "GuardedShellError",
    "InvalidRequestError",
    "UnsupportedShellBehaviorError",
    "InterpreterModeBlockedError",
    "PrivilegeDeniedError",
    "ExecutableNotFoundError",
    "ExecutableUntrustedError",
    "WorkspaceEscapeError",
    "SensitivePathError",
    "DangerousEnvironmentError",
    "InvalidStdinError",
    "DestructiveCommandError",
    "GitShellMutationDeniedError",
    "ShellTimeoutError",
    "TerminationUnverifiedError",
    "OperationBlockedError",
    "CapabilityUnavailableError",
    "ExecutionFailedError",
    "PreflightStaleError",
    "AuthorizationRequiredError",
    "AuthorizationMismatchError",
    "AuthorizationExpiredError",
    "AuthorizationAlreadyUsedError",
]
