"""Guarded filesystem capability for Voscus Core.

An optional, in-process capability that mediates agent/connector filesystem
actions (read/write/delete/mkdir/rename/move) through the canonical Voscus
policy/decision pipeline and the tamper-evident audit chain. See
``docs/guarded-filesystem.md`` for the threat model, guarantees, and limitations.
"""

from __future__ import annotations

from voscus.guarded_files.authorization import (
    CapabilityRegistry,
    FilesystemExecutionCapability,
)
from voscus.guarded_files.config import GuardedFilesystemConfig
from voscus.guarded_files.errors import (
    AuthorizationAlreadyUsedError,
    AuthorizationExpiredError,
    AuthorizationMismatchError,
    AuthorizationRequiredError,
    CapabilityUnavailableError,
    CredentialReadBlockedError,
    CrossDeviceMoveError,
    GuardedFilesystemError,
    ImpactLimitExceededError,
    InvalidRequestError,
    OperationBlockedError,
    OperationNotReversibleError,
    OverwriteNotAuthorizedError,
    PathAlreadyExistsError,
    PathNotFoundError,
    PreflightStaleError,
    RecursiveOperationNotAuthorizedError,
    SensitivePathError,
    SpecialFileError,
    SymlinkEscapeError,
    WorkspaceEscapeError,
    WorkspaceRootProtectedError,
)
from voscus.guarded_files.models import (
    ActorIdentity,
    FilesystemActionRequest,
    FilesystemDeleteResult,
    FilesystemMkdirResult,
    FilesystemMoveResult,
    FilesystemOperation,
    FilesystemPreflightAssessment,
    FilesystemReadResult,
    FilesystemRenameResult,
    FilesystemResult,
    FilesystemWriteResult,
    ReversibilityClass,
    SensitivityCategory,
)
from voscus.guarded_files.service import GuardedFilesystem

__all__ = [
    "GuardedFilesystem",
    "GuardedFilesystemConfig",
    "CapabilityRegistry",
    "FilesystemExecutionCapability",
    "FilesystemActionRequest",
    "FilesystemOperation",
    "FilesystemPreflightAssessment",
    "ActorIdentity",
    "ReversibilityClass",
    "SensitivityCategory",
    "FilesystemResult",
    "FilesystemReadResult",
    "FilesystemWriteResult",
    "FilesystemDeleteResult",
    "FilesystemMkdirResult",
    "FilesystemRenameResult",
    "FilesystemMoveResult",
    # Errors
    "GuardedFilesystemError",
    "WorkspaceEscapeError",
    "SymlinkEscapeError",
    "SpecialFileError",
    "PathNotFoundError",
    "PathAlreadyExistsError",
    "SensitivePathError",
    "CredentialReadBlockedError",
    "WorkspaceRootProtectedError",
    "OverwriteNotAuthorizedError",
    "RecursiveOperationNotAuthorizedError",
    "ImpactLimitExceededError",
    "InvalidRequestError",
    "OperationBlockedError",
    "OperationNotReversibleError",
    "CrossDeviceMoveError",
    "CapabilityUnavailableError",
    "AuthorizationRequiredError",
    "AuthorizationMismatchError",
    "AuthorizationExpiredError",
    "AuthorizationAlreadyUsedError",
    "PreflightStaleError",
]
