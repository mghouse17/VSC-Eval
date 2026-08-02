"""Typed, sanitized errors for the guarded filesystem capability.

Every public failure is a GuardedFilesystemError subclass carrying a stable
machine-readable ``code`` and a generic ``public_message``. The convention
mirrors ``voscus.db.errors`` (a stable ``code`` class attribute) and the engine
domain-error style (subclass ``ValueError`` so a broad ``except`` still works).

SECURITY: neither ``code`` nor ``public_message`` ever contains file contents,
secret values, or attacker-controlled path text. Internal detail (paths,
underlying OS error) may be attached to ``detail`` for correlated logging but is
never part of the sanitized public surface.
"""

from __future__ import annotations

from voscus.capabilities import (
    CapabilityAlreadyUsedError,
    CapabilityExpiredError,
    CapabilityMismatchError,
)

__all__ = [
    "GuardedFilesystemError",
    "WorkspaceEscapeError",
    "SymlinkEscapeError",
    "PathNotFoundError",
    "PathAlreadyExistsError",
    "InvalidPathTypeError",
    "SpecialFileError",
    "SensitivePathError",
    "CredentialReadBlockedError",
    "WorkspaceRootProtectedError",
    "GitStateUnknownError",
    "OverwriteNotAuthorizedError",
    "RecursiveOperationNotAuthorizedError",
    "ImpactLimitExceededError",
    "InvalidRequestError",
    "OperationBlockedError",
    "AuthorizationRequiredError",
    "AuthorizationMismatchError",
    "AuthorizationExpiredError",
    "AuthorizationAlreadyUsedError",
    "PreflightStaleError",
    "OperationNotReversibleError",
    "CrossDeviceMoveError",
    "CapabilityUnavailableError",
    "ExecutionFailedError",
]


class GuardedFilesystemError(ValueError):
    """Base class for every guarded filesystem failure.

    ``code`` is a stable identifier suitable for machine handling; instances
    carry a sanitized ``public_message`` (safe to return to a caller) and an
    optional internal ``detail`` string for correlated logging only.
    """

    code: str = "guarded_fs_error"

    def __init__(
        self, public_message: str | None = None, *, detail: str | None = None
    ) -> None:
        self.public_message = public_message or self._default_message
        self.detail = detail
        super().__init__(self.public_message)

    # Subclasses override to give a stable default that never echoes input.
    _default_message = "The guarded filesystem operation could not be completed."


class WorkspaceEscapeError(GuardedFilesystemError):
    """A source or destination path resolves outside the workspace root."""

    code = "workspace_escape"
    _default_message = "The path resolves outside the configured workspace."


class SymlinkEscapeError(GuardedFilesystemError):
    """A path target or an intermediate component is a symbolic link."""

    code = "symlink_escape"
    _default_message = "Symbolic links are not permitted for this operation."


class PathNotFoundError(GuardedFilesystemError):
    """A required source path does not exist."""

    code = "path_not_found"
    _default_message = "The requested path does not exist."


class PathAlreadyExistsError(GuardedFilesystemError):
    """A destination already exists and overwrite was not authorized."""

    code = "path_already_exists"
    _default_message = "The destination path already exists."


class InvalidPathTypeError(GuardedFilesystemError):
    """The path is not the object type the operation requires."""

    code = "invalid_path_type"
    _default_message = "The path is not the expected type for this operation."


class SpecialFileError(GuardedFilesystemError):
    """The path is a special file (socket, FIFO, device)."""

    code = "special_file"
    _default_message = "Special files are not supported."


class SensitivePathError(GuardedFilesystemError):
    """A sensitive or protected path was targeted in a disallowed way."""

    code = "sensitive_path"
    _default_message = "The path is sensitive or protected."


class CredentialReadBlockedError(SensitivePathError):
    """Reading a credential / private-key / auth-config path is blocked."""

    code = "credential_read_blocked"
    _default_message = "Reading credential-classified files is not permitted."


class WorkspaceRootProtectedError(GuardedFilesystemError):
    """An attempt to delete or move the workspace root itself."""

    code = "workspace_root_protected"
    _default_message = "The workspace root cannot be deleted or moved."


class GitStateUnknownError(GuardedFilesystemError):
    """Git state could not be determined and the operation cannot proceed."""

    code = "git_state_unknown"
    _default_message = "Git state could not be determined for the path."


class OverwriteNotAuthorizedError(GuardedFilesystemError):
    """The operation would overwrite an existing path without an explicit flag."""

    code = "overwrite_not_authorized"
    _default_message = "Overwriting requires an explicit overwrite request."


class RecursiveOperationNotAuthorizedError(GuardedFilesystemError):
    """A directory operation affects children without an explicit recursive flag."""

    code = "recursive_operation_not_authorized"
    _default_message = "This operation requires an explicit recursive request."


class ImpactLimitExceededError(GuardedFilesystemError):
    """Impact traversal exceeded the configured inspection limit (fail closed)."""

    code = "impact_limit_exceeded"
    _default_message = "The operation affects more entries than can be safely assessed."


class InvalidRequestError(GuardedFilesystemError):
    """The request combines incompatible parameters or is malformed."""

    code = "invalid_request"
    _default_message = "The filesystem request is invalid."


class OperationBlockedError(GuardedFilesystemError):
    """The policy pipeline returned BLOCK for the operation."""

    code = "operation_blocked"
    _default_message = "The operation is blocked by policy."


class AuthorizationRequiredError(GuardedFilesystemError):
    """The decision is ESCALATE; a persisted approval must be resolved first.

    ``approval_id`` is the escalation an operator resolves through the
    authenticated approvals API. The caller then re-invokes the SAME operation
    with ``approval_id=`` — that record, not this exception and not any
    caller-supplied identity, is what authorizes the execution.

    ``assessment`` is the pending preflight assessment, kept for diagnostics and
    correlation. It confers no authority: nothing can be minted from it.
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


class AuthorizationMismatchError(CapabilityMismatchError, GuardedFilesystemError):
    """A capability does not match the operation being executed.

    Multiply-inherits the shared ``CapabilityMismatchError`` (so the shared
    ``CapabilityRegistry`` raises it) AND ``GuardedFilesystemError`` (so the
    existing guarded-files exception contract — codes, catchability, isinstance —
    is preserved exactly).
    """

    code = "authorization_mismatch"
    _default_message = "The authorization does not match this operation."


class AuthorizationExpiredError(CapabilityExpiredError, GuardedFilesystemError):
    """A capability's time-to-live has elapsed."""

    code = "authorization_expired"
    _default_message = "The authorization has expired."


class AuthorizationAlreadyUsedError(CapabilityAlreadyUsedError, GuardedFilesystemError):
    """A single-use capability was already claimed or consumed."""

    code = "authorization_already_used"
    _default_message = "The authorization has already been used."


class PreflightStaleError(GuardedFilesystemError):
    """Observed state changed between preflight and execution."""

    code = "preflight_stale"
    _default_message = "Filesystem state changed since the operation was assessed."


class OperationNotReversibleError(GuardedFilesystemError):
    """A required recovery/backup guarantee cannot be provided."""

    code = "operation_not_reversible"
    _default_message = "The operation cannot be made reversible as required."


class CrossDeviceMoveError(GuardedFilesystemError):
    """A rename/move/quarantine would cross a filesystem boundary."""

    code = "cross_device_move"
    _default_message = "Cross-device moves are not supported."


class CapabilityUnavailableError(GuardedFilesystemError):
    """The guarded filesystem capability is not configured or misconfigured."""

    code = "capability_unavailable"
    _default_message = "The guarded filesystem capability is not available."


class ExecutionFailedError(GuardedFilesystemError):
    """The filesystem mutation failed at execution time."""

    code = "execution_failed"
    _default_message = "The filesystem operation failed during execution."
