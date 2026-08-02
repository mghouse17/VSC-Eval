"""Typed, sanitized errors for the guarded shell capability.

Every public failure is a ``GuardedShellError`` subclass carrying a stable
machine-readable ``code`` and a generic ``public_message``. Auth errors
multiply-inherit the shared ``voscus.capabilities`` errors so the shared
``CapabilityRegistry`` raises them, while keeping the guarded-shell contract.

SECURITY: neither ``code`` nor ``public_message`` ever contains command output,
secret values, environment values, or attacker-controlled path/argv text.
"""

from __future__ import annotations

from voscus.capabilities import (
    CapabilityAlreadyUsedError,
    CapabilityExpiredError,
    CapabilityMismatchError,
)

__all__ = [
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
    "OutputLimitExceededError",
    "PreflightStaleError",
    "TerminationUnverifiedError",
    "OperationBlockedError",
    "CapabilityUnavailableError",
    "ExecutionFailedError",
    "AuthorizationRequiredError",
    "AuthorizationMismatchError",
    "AuthorizationExpiredError",
    "AuthorizationAlreadyUsedError",
]


class GuardedShellError(ValueError):
    """Base class for every guarded shell failure."""

    code: str = "guarded_shell_error"
    _default_message = "The guarded shell operation could not be completed."

    def __init__(
        self, public_message: str | None = None, *, detail: str | None = None
    ) -> None:
        self.public_message = public_message or self._default_message
        self.detail = detail
        super().__init__(self.public_message)


class InvalidRequestError(GuardedShellError):
    """The request combines incompatible parameters or is malformed."""

    code = "invalid_request"
    _default_message = "The shell request is invalid."


class UnsupportedShellBehaviorError(GuardedShellError):
    """A raw shell string or shell-command interpreter mode was requested."""

    code = "unsupported_shell_behavior"
    _default_message = "Raw shell strings and shell-command modes are not permitted."


class InterpreterModeBlockedError(GuardedShellError):
    """An inline-code or interactive interpreter invocation was requested."""

    code = "interpreter_mode_blocked"
    _default_message = "Inline and interactive interpreter modes are not permitted."


class PrivilegeDeniedError(GuardedShellError):
    """Privilege escalation was requested or the process runs as root/admin."""

    code = "privilege_denied"
    _default_message = "Privilege escalation is not permitted."


class ExecutableNotFoundError(GuardedShellError):
    """The requested executable could not be resolved."""

    code = "executable_not_found"
    _default_message = "The requested executable was not found."


class ExecutableUntrustedError(GuardedShellError):
    """The executable is not allowlisted and a strict allowlist is required."""

    code = "executable_untrusted"
    _default_message = "The executable is not trusted."


class WorkspaceEscapeError(GuardedShellError):
    """A working directory or declared path resolves outside the workspace."""

    code = "workspace_escape"
    _default_message = "A path resolves outside the configured workspace."


class SensitivePathError(GuardedShellError):
    """A sensitive or protected path was targeted in a disallowed way."""

    code = "sensitive_path"
    _default_message = "A path is sensitive or protected."


class DangerousEnvironmentError(GuardedShellError):
    """A dangerous loader/resolution environment variable was requested."""

    code = "dangerous_environment"
    _default_message = "A dangerous environment variable was requested."


class InvalidStdinError(GuardedShellError):
    """The stdin policy is unsupported (e.g. interactive/inherited)."""

    code = "invalid_stdin"
    _default_message = "The requested stdin mode is not permitted."


class DestructiveCommandError(GuardedShellError):
    """A catastrophic destructive system command was detected."""

    code = "destructive_command"
    _default_message = "The command is a prohibited destructive system command."


class GitShellMutationDeniedError(GuardedShellError):
    """The Git CLI was requested through the generic shell boundary."""

    code = "git_shell_mutation_denied"
    _default_message = "Git operations are not permitted through the shell facade."


class ShellTimeoutError(GuardedShellError):
    """Execution exceeded the wall-clock or idle timeout."""

    code = "timeout"
    _default_message = "The command timed out."


class OutputLimitExceededError(GuardedShellError):
    """Output exceeded the configured retention/observation bound."""

    code = "output_limit_exceeded"
    _default_message = "The command produced too much output."


class PreflightStaleError(GuardedShellError):
    """Observed state changed between preflight and execution."""

    code = "preflight_stale"
    _default_message = "Execution state changed since the operation was assessed."


class TerminationUnverifiedError(GuardedShellError):
    """The process tree could not be verified terminated."""

    code = "termination_unverified"
    _default_message = "The process tree could not be verified terminated."


class OperationBlockedError(GuardedShellError):
    """The policy pipeline returned BLOCK for the operation."""

    code = "operation_blocked"
    _default_message = "The operation is blocked by policy."


class CapabilityUnavailableError(GuardedShellError):
    """The guarded shell capability is not configured or misconfigured."""

    code = "capability_unavailable"
    _default_message = "The guarded shell capability is not available."


class ExecutionFailedError(GuardedShellError):
    """The command failed at execution time."""

    code = "execution_failed"
    _default_message = "The shell command failed during execution."


class AuthorizationRequiredError(GuardedShellError):
    """The decision is ESCALATE; a persisted approval must be resolved first.

    ``approval_id`` is the escalation an operator resolves through the
    authenticated approvals API; the caller then re-invokes the SAME operation
    with ``approval_id=``.

    ``assessment`` is the pending preflight assessment, kept for diagnostics and
    correlation — it confers no authority, and **never** carries raw secret
    values (only presence/locations/classifications/bindings).
    """

    code = "authorization_required"
    _default_message = "This operation requires approval before it can run."

    def __init__(
        self,
        public_message: str | None = None,
        *,
        detail: str | None = None,
        assessment: object | None = None,
        approval_id: str | None = None,
    ) -> None:
        self.assessment = assessment
        self.approval_id = approval_id
        super().__init__(public_message, detail=detail)


class AuthorizationMismatchError(CapabilityMismatchError, GuardedShellError):
    """A capability does not match the operation being executed."""

    code = "authorization_mismatch"
    _default_message = "The authorization does not match this operation."


class AuthorizationExpiredError(CapabilityExpiredError, GuardedShellError):
    """A capability's time-to-live has elapsed."""

    code = "authorization_expired"
    _default_message = "The authorization has expired."


class AuthorizationAlreadyUsedError(CapabilityAlreadyUsedError, GuardedShellError):
    """A single-use capability was already claimed or consumed."""

    code = "authorization_already_used"
    _default_message = "The authorization has already been used."
