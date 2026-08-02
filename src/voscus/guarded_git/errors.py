"""Typed, sanitized errors for the guarded git capability.

Mirrors the guarded-filesystem/shell error contract: every public failure is a
``GuardedGitError`` subclass (a ``ValueError``) carrying a stable machine-readable
``code`` and a generic ``public_message``. Internal detail may ride on ``detail``
for correlated logging only.

SECURITY: neither ``code`` nor ``public_message`` ever contains repository
contents, remote URLs, credentials, or attacker-controlled ref/branch text.
"""

from __future__ import annotations

from voscus.capabilities import (
    CapabilityAlreadyUsedError,
    CapabilityExpiredError,
    CapabilityMismatchError,
)

__all__ = [
    "GuardedGitError",
    "NotARepositoryError",
    "CorruptRepositoryError",
    "RepositoryEscapeError",
    "DetachedHeadError",
    "UnsupportedGitOperationError",
    "InvalidGitArgumentError",
    "NoStagedChangesError",
    "RemoteUnverifiedError",
    "RemoteNotConfiguredError",
    "UnsafeRemoteError",
    "UnsafeGitConfigurationError",
    "OperationBlockedError",
    "AuthorizationRequiredError",
    "AuthorizationMismatchError",
    "AuthorizationExpiredError",
    "AuthorizationAlreadyUsedError",
    "PreflightStaleError",
    "CapabilityUnavailableError",
    "ExecutionFailedError",
    "GitProcessError",
]


class GuardedGitError(ValueError):
    """Base class for every guarded git failure.

    ``code`` is a stable identifier for machine handling; instances carry a
    sanitized ``public_message`` and an optional internal ``detail`` string.
    """

    code: str = "guarded_git_error"
    _default_message = "The guarded git operation could not be completed."

    def __init__(
        self, public_message: str | None = None, *, detail: str | None = None
    ) -> None:
        self.public_message = public_message or self._default_message
        self.detail = detail
        super().__init__(self.public_message)


class NotARepositoryError(GuardedGitError):
    """The working directory is not inside a git repository."""

    code = "not_a_repository"
    _default_message = "The workspace is not a git repository."


class CorruptRepositoryError(GuardedGitError):
    """The repository state could not be determined (fail closed)."""

    code = "corrupt_repository"
    _default_message = "The git repository state could not be determined."


class RepositoryEscapeError(GuardedGitError):
    """The repository root resolves outside the configured workspace."""

    code = "repository_escape"
    _default_message = "The repository resolves outside the configured workspace."


class DetachedHeadError(GuardedGitError):
    """HEAD is detached; commit/push require a checked-out branch."""

    code = "detached_head"
    _default_message = "HEAD is detached; a checked-out branch is required."


class UnsupportedGitOperationError(GuardedGitError):
    """The requested git operation/flag is not supported in this phase."""

    code = "unsupported_git_operation"
    _default_message = "The requested git operation is not supported."


class InvalidGitArgumentError(GuardedGitError):
    """A ref/branch/remote/message argument failed structural validation."""

    code = "invalid_git_argument"
    _default_message = "The git request contains an invalid argument."


class NoStagedChangesError(GuardedGitError):
    """A normal commit has no staged changes (staged tree == HEAD tree)."""

    code = "no_staged_changes"
    _default_message = "There are no staged changes to commit."


class RemoteUnverifiedError(GuardedGitError):
    """The remote ref state could not be verified (fail closed)."""

    code = "remote_unverified"
    _default_message = "The remote repository state could not be verified."


class RemoteNotConfiguredError(GuardedGitError):
    """The requested remote name is not in the configured allowlist."""

    code = "remote_not_configured"
    _default_message = "The requested remote is not configured."


class UnsafeRemoteError(GuardedGitError):
    """The effective push URL uses an unapproved transport or host."""

    code = "unsafe_remote"
    _default_message = "The configured Git remote is not permitted."


class UnsafeGitConfigurationError(GuardedGitError):
    """Repository configuration can redirect or execute Git behavior."""

    code = "unsafe_git_configuration"
    _default_message = "The repository contains unsafe Git configuration."


class OperationBlockedError(GuardedGitError):
    """The policy pipeline returned BLOCK for the operation."""

    code = "operation_blocked"
    _default_message = "The operation is blocked by policy."


class AuthorizationRequiredError(GuardedGitError):
    """The decision is ESCALATE; a persisted approval must be resolved first.

    ``approval_id`` is the escalation an operator resolves through the
    authenticated approvals API; the caller then re-invokes the SAME operation
    with ``approval_id=``. ``assessment`` is the pending preflight assessment,
    kept for diagnostics and correlation — it confers no authority.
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


class AuthorizationMismatchError(CapabilityMismatchError, GuardedGitError):
    """A capability does not match the operation being executed."""

    code = "authorization_mismatch"
    _default_message = "The authorization does not match this operation."


class AuthorizationExpiredError(CapabilityExpiredError, GuardedGitError):
    """A capability's time-to-live has elapsed."""

    code = "authorization_expired"
    _default_message = "The authorization has expired."


class AuthorizationAlreadyUsedError(CapabilityAlreadyUsedError, GuardedGitError):
    """A single-use capability was already claimed or consumed."""

    code = "authorization_already_used"
    _default_message = "The authorization has already been used."


class PreflightStaleError(GuardedGitError):
    """Observed repository/remote state changed between preflight and execution."""

    code = "preflight_stale"
    _default_message = "Repository state changed since the operation was assessed."


class CapabilityUnavailableError(GuardedGitError):
    """The guarded git capability is not configured or misconfigured."""

    code = "capability_unavailable"
    _default_message = "The guarded git capability is not available."


class ExecutionFailedError(GuardedGitError):
    """The git operation failed at execution time."""

    code = "execution_failed"
    _default_message = "The git operation failed during execution."


class GitProcessError(GuardedGitError):
    """The git subprocess could not be launched or timed out (internal)."""

    code = "git_process_error"
    _default_message = "The git process could not be completed."
