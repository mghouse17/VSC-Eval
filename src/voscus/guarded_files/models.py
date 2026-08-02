"""Typed models for the guarded filesystem capability.

All models are frozen dataclasses validated in ``__post_init__`` (the codebase
convention — no pydantic). The request carries untrusted caller intent; the
assessment models carry only independently-derived facts.

SECURITY: no model stores raw file contents. Write content is represented by its
SHA-256 digest only (``content_sha256``); the raw bytes live transiently on the
request and never enter payload, observation, audit, or fingerprints.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import Enum
from typing import Any

from voscus.capabilities import ActorIdentity  # re-exported for back-compat
from voscus.guarded_files.errors import InvalidRequestError

__all__ = [
    "FilesystemOperation",
    "SensitivityCategory",
    "ReversibilityClass",
    "HashStatus",
    "PathObjectType",
    "AuditOutcome",
    "ActorIdentity",
    "FilesystemActionRequest",
    "PathIdentity",
    "PathAssessment",
    "GitPathStatus",
    "SensitivityAssessment",
    "ImpactAssessment",
    "ReversibilityAssessment",
    "FilesystemPreflightAssessment",
    "FilesystemResult",
    "FilesystemReadResult",
    "FilesystemWriteResult",
    "FilesystemDeleteResult",
    "FilesystemMkdirResult",
    "FilesystemRenameResult",
    "FilesystemMoveResult",
    "SECRET_CATEGORIES",
    "MUTATING_OPERATIONS",
]


class FilesystemOperation(str, Enum):
    """The six guarded filesystem operations."""

    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    MKDIR = "mkdir"
    RENAME = "rename"
    MOVE = "move"


MUTATING_OPERATIONS: frozenset[FilesystemOperation] = frozenset(
    {
        FilesystemOperation.WRITE,
        FilesystemOperation.DELETE,
        FilesystemOperation.MKDIR,
        FilesystemOperation.RENAME,
        FilesystemOperation.MOVE,
    }
)

# Operations that take a destination path.
_DESTINATION_OPERATIONS: frozenset[FilesystemOperation] = frozenset(
    {FilesystemOperation.RENAME, FilesystemOperation.MOVE}
)


class SensitivityCategory(str, Enum):
    """Sensitivity classification categories.

    Only the secret-implying categories (see ``SECRET_CATEGORIES``) map to the
    connector-observation ``secrets_detected`` signal; the rest are protected via
    payload facts and structural rules but are never labelled "detected secret".
    """

    CREDENTIAL = "credential"
    PRIVATE_KEY = "private_key"
    AUTH_CONFIG = "auth_config"
    POLICY = "policy"
    AUDIT = "audit"
    DATABASE = "database"
    VERSION_CONTROL = "version_control"
    VOSCUS_STATE = "voscus_state"


SECRET_CATEGORIES: frozenset[SensitivityCategory] = frozenset(
    {
        SensitivityCategory.CREDENTIAL,
        SensitivityCategory.PRIVATE_KEY,
        SensitivityCategory.AUTH_CONFIG,
    }
)


class ReversibilityClass(str, Enum):
    """How reversible a mutation is."""

    FULLY_REVERSIBLE = "FULLY_REVERSIBLE"
    REVERSIBLE_WITH_BACKUP = "REVERSIBLE_WITH_BACKUP"
    PARTIALLY_REVERSIBLE = "PARTIALLY_REVERSIBLE"
    IRREVERSIBLE = "IRREVERSIBLE"
    UNKNOWN = "UNKNOWN"


class HashStatus(str, Enum):
    """Status of a content hash used for identity/authorization."""

    OK = "ok"
    TOO_LARGE = "too_large"
    ERROR = "error"
    NOT_APPLICABLE = "not_applicable"


class PathObjectType(str, Enum):
    """Filesystem object type of a resolved path."""

    FILE = "file"
    DIRECTORY = "directory"
    SYMLINK = "symlink"
    SPECIAL = "special"
    MISSING = "missing"


class AuditOutcome(str, Enum):
    """Internal execution outcome classification (never the public message).

    Distinguishes the dual-write / partial-mutation / recovery states so
    operators can reconcile filesystem vs audit divergence (R4/C4/R31-R33). The
    public error stays ``execution_failed`` regardless.
    """

    NOT_STARTED = "not_started"
    SUCCEEDED = "succeeded"
    SUCCEEDED_AUDIT_FAILED = "mutation_succeeded_audit_failed"
    # No mutation occurred.
    FAILED_BEFORE_CHANGE = "mutation_failed_before_change"
    # A recovery artifact (backup/quarantine op-dir) was created but the target
    # was never mutated; the artifact was cleaned up and retry is safe.
    FAILED_AFTER_RECOVERY_PREPARATION = "mutation_failed_after_recovery_preparation"
    # A partial/complete mutation was rolled back successfully.
    PARTIAL_MUTATION_RECOVERED = "partial_mutation_recovered"
    MUTATION_RECOVERED_AFTER_AUDIT_FAILURE = "mutation_recovered_after_audit_failure"
    # Recovery could not restore the original state; operator reconciliation
    # required (a high-severity log is emitted).
    PARTIAL_MUTATION_STATE_UNKNOWN = "partial_mutation_state_unknown"
    STATE_UNKNOWN = "mutation_state_unknown"


# ActorIdentity now lives in voscus.capabilities (shared) and is re-exported at
# the top of this module for backward compatibility.


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class FilesystemActionRequest:
    """Untrusted caller intent for one guarded filesystem operation.

    Validates incompatible parameter combinations at construction. ``content``
    (write only) may be ``bytes`` or ``str``; ``str`` is UTF-8 encoded. The raw
    bytes are never persisted — only their digest via ``content_sha256``.
    """

    operation: FilesystemOperation
    path: str
    destination: str | None = None
    content: bytes | str | None = None
    overwrite: bool = False
    recursive: bool = False
    create_parents: bool = False
    expected_sha256: str | None = None

    def __post_init__(self) -> None:  # pylint: disable=too-many-branches
        if not isinstance(self.operation, FilesystemOperation):
            raise InvalidRequestError(detail="operation must be a FilesystemOperation")
        if not isinstance(self.path, str) or not self.path.strip():
            raise InvalidRequestError(detail="path must be a non-empty string")

        needs_dest = self.operation in _DESTINATION_OPERATIONS
        if needs_dest:
            if not isinstance(self.destination, str) or not self.destination.strip():
                raise InvalidRequestError(
                    detail=f"{self.operation.value} requires a destination path"
                )
        elif self.destination is not None:
            raise InvalidRequestError(
                detail=f"{self.operation.value} does not accept a destination"
            )

        if self.operation is FilesystemOperation.WRITE:
            if self.content is None:
                raise InvalidRequestError(detail="write requires content")
            if not isinstance(self.content, (bytes, str)):
                raise InvalidRequestError(detail="content must be bytes or str")
        elif self.content is not None:
            raise InvalidRequestError(
                detail=f"{self.operation.value} does not accept content"
            )

        for flag_name in ("overwrite", "recursive", "create_parents"):
            if not isinstance(getattr(self, flag_name), bool):
                raise InvalidRequestError(detail=f"{flag_name} must be a bool")

        # recursive is only meaningful for delete/move (directory-affecting ops).
        if self.recursive and self.operation not in {
            FilesystemOperation.DELETE,
            FilesystemOperation.MOVE,
        }:
            raise InvalidRequestError(
                detail=f"recursive is not valid for {self.operation.value}"
            )
        # create_parents is only meaningful for write/mkdir/rename/move.
        if self.create_parents and self.operation in {
            FilesystemOperation.READ,
            FilesystemOperation.DELETE,
        }:
            raise InvalidRequestError(
                detail=f"create_parents is not valid for {self.operation.value}"
            )
        if self.expected_sha256 is not None and (
            not isinstance(self.expected_sha256, str) or not self.expected_sha256.strip()
        ):
            raise InvalidRequestError(detail="expected_sha256 must be a non-empty string")

    def content_bytes(self) -> bytes | None:
        """Return the write content as bytes (UTF-8 for str), or None."""
        if self.content is None:
            return None
        if isinstance(self.content, bytes):
            return self.content
        return self.content.encode("utf-8")

    def content_sha256(self) -> str | None:
        """Return the SHA-256 hex digest of the write content, or None."""
        data = self.content_bytes()
        if data is None:
            return None
        return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class PathIdentity:
    """Type-aware identity of a path used for stale-state detection (R20).

    Identity fields vary by object type: files carry size/mtime/sha256 (when
    within the hashing limit); directories carry mtime + an impact summary;
    absent destinations carry the closest existing parent's identity. A missing
    or oversized hash is represented explicitly (``hash_status``) and never as
    "unchanged".
    """

    object_type: PathObjectType
    exists: bool
    device: int | None = None
    inode: int | None = None
    size: int | None = None
    mtime_ns: int | None = None
    sha256: str | None = None
    hash_status: HashStatus = HashStatus.NOT_APPLICABLE
    nlink: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible, fingerprint-stable representation."""
        return {
            "object_type": self.object_type.value,
            "exists": self.exists,
            "device": self.device,
            "inode": self.inode,
            "size": self.size,
            "mtime_ns": self.mtime_ns,
            "sha256": self.sha256,
            "hash_status": self.hash_status.value,
            "nlink": self.nlink,
        }


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class PathAssessment:
    """Structured result of resolving and classifying one path."""

    requested_path: str
    absolute_path: str
    workspace_root: str
    workspace_relative: str | None
    inside_workspace: bool
    exists: bool
    is_symlink: bool
    is_file: bool
    is_dir: bool
    is_special: bool
    parent_exists: bool
    resolved_target: str
    object_type: PathObjectType
    identity: PathIdentity
    closest_existing_parent: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation (no raw contents)."""
        return {
            "requested_path": self.requested_path,
            "workspace_relative": self.workspace_relative,
            "inside_workspace": self.inside_workspace,
            "exists": self.exists,
            "is_symlink": self.is_symlink,
            "is_file": self.is_file,
            "is_dir": self.is_dir,
            "is_special": self.is_special,
            "parent_exists": self.parent_exists,
            "resolved_target": self.resolved_target,
            "object_type": self.object_type.value,
            "identity": self.identity.to_dict(),
        }


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class GitPathStatus:
    """Independently observed Git state for a single path (R17)."""

    repository_detected: bool
    tracked: bool = False
    modified: bool = False
    staged: bool = False
    untracked: bool = False
    ignored: bool = False
    status_unknown: bool = False
    tracked_descendant_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation."""
        return {
            "repository_detected": self.repository_detected,
            "tracked": self.tracked,
            "modified": self.modified,
            "staged": self.staged,
            "untracked": self.untracked,
            "ignored": self.ignored,
            "status_unknown": self.status_unknown,
            "tracked_descendant_count": self.tracked_descendant_count,
        }


@dataclass(frozen=True, kw_only=True)
class SensitivityAssessment:
    """Result of the centralized sensitivity classifier."""

    sensitive: bool
    category: SensitivityCategory | None = None
    matched_rule: str | None = None
    reason: str | None = None

    @property
    def is_secret(self) -> bool:
        """True only for secret-implying categories (maps to secrets_detected)."""
        return self.category in SECRET_CATEGORIES

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation (no secret values)."""
        return {
            "sensitive": self.sensitive,
            "category": self.category.value if self.category else None,
            "matched_rule": self.matched_rule,
            "reason": self.reason,
        }


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class ImpactAssessment:
    """Bounded count of the entries an operation may affect (R14/R19)."""

    direct_path_count: int
    descendant_file_count: int = 0
    descendant_directory_count: int = 0
    traversal_truncated: bool = False
    directories_to_create: tuple[str, ...] = ()

    @property
    def total_entry_count(self) -> int:
        """direct + descendant files + descendant directories (fixed definition)."""
        return (
            self.direct_path_count
            + self.descendant_file_count
            + self.descendant_directory_count
        )

    @property
    def multiple_entries(self) -> bool:
        """Whether the operation affects more than one entry."""
        return self.total_entry_count > 1

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation."""
        return {
            "direct_path_count": self.direct_path_count,
            "descendant_file_count": self.descendant_file_count,
            "descendant_directory_count": self.descendant_directory_count,
            "total_entry_count": self.total_entry_count,
            "multiple_entries": self.multiple_entries,
            "traversal_truncated": self.traversal_truncated,
            "directories_to_create": list(self.directories_to_create),
        }


@dataclass(frozen=True, kw_only=True)
class ReversibilityAssessment:
    """How reversible the operation is and whether a backup is required."""

    classification: ReversibilityClass
    backup_required: bool
    backup_available: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation."""
        return {
            "classification": self.classification.value,
            "backup_required": self.backup_required,
            "backup_available": self.backup_available,
            "reason": self.reason,
        }


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class FilesystemPreflightAssessment:
    """Consolidated, side-effect-free assessment consumed by the executor.

    Carries both fingerprints so the executor can bind and revalidate without
    recomputing unrelated state. It is built before policy evaluation; the
    decision and policy version are attached to the execution capability, not
    here.
    """

    request: FilesystemActionRequest
    actor: ActorIdentity
    source: PathAssessment
    destination: PathAssessment | None
    source_git: GitPathStatus
    destination_git: GitPathStatus | None
    source_sensitivity: SensitivityAssessment
    destination_sensitivity: SensitivityAssessment | None
    reversibility: ReversibilityAssessment
    impact: ImpactAssessment
    overwrite_detected: bool
    destructive: bool
    git_sensitive_mutation: bool
    action_type: str
    execution_scope: str
    request_fingerprint: str
    assessment_fingerprint: str
    warnings: tuple[str, ...] = ()
    risk_factors: tuple[str, ...] = ()

    def to_audit_metadata(self) -> dict[str, Any]:
        """Return audit-safe metadata (no contents, no secret values)."""
        return {
            "operation": self.request.operation.value,
            "source": self.source.to_dict(),
            "destination": self.destination.to_dict() if self.destination else None,
            "source_git": self.source_git.to_dict(),
            "destination_git": (
                self.destination_git.to_dict() if self.destination_git else None
            ),
            "source_sensitivity": self.source_sensitivity.to_dict(),
            "destination_sensitivity": (
                self.destination_sensitivity.to_dict()
                if self.destination_sensitivity
                else None
            ),
            "reversibility": self.reversibility.to_dict(),
            "impact": self.impact.to_dict(),
            "overwrite_detected": self.overwrite_detected,
            "destructive": self.destructive,
            "git_sensitive_mutation": self.git_sensitive_mutation,
            "action_type": self.action_type,
            "execution_scope": self.execution_scope,
            "request_fingerprint": self.request_fingerprint,
            "assessment_fingerprint": self.assessment_fingerprint,
            "warnings": list(self.warnings),
            "risk_factors": list(self.risk_factors),
        }


@dataclass(frozen=True, kw_only=True)
class FilesystemResult:
    """Base result shared by every operation (C3)."""

    operation: FilesystemOperation
    operation_id: str
    decision: str
    warnings: tuple[str, ...]
    source: str
    destination: str | None
    audit_outcome: AuditOutcome

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation."""
        return {
            "operation": self.operation.value,
            "operation_id": self.operation_id,
            "decision": self.decision,
            "warnings": list(self.warnings),
            "source": self.source,
            "destination": self.destination,
            "audit_outcome": self.audit_outcome.value,
        }


@dataclass(frozen=True, kw_only=True)
class FilesystemReadResult(FilesystemResult):
    """Result of a guarded read (content included only when authorized)."""

    size_bytes: int
    sha256: str
    encoding: str | None
    content: bytes | str

    def to_dict(self) -> dict[str, Any]:
        base = super().to_dict()
        base.update(
            {
                "size_bytes": self.size_bytes,
                "sha256": self.sha256,
                "encoding": self.encoding,
                # content intentionally excluded from the serialized/audit form
            }
        )
        return base


@dataclass(frozen=True, kw_only=True)
class FilesystemWriteResult(FilesystemResult):
    """Result of a guarded write."""

    created: bool
    overwrote: bool
    previous_sha256: str | None
    new_sha256: str
    previous_size: int | None
    new_size: int
    backup_created: bool

    def to_dict(self) -> dict[str, Any]:
        return {**super().to_dict(), "created": self.created,
                "overwrote": self.overwrote,
                "previous_sha256": self.previous_sha256,
                "new_sha256": self.new_sha256,
                "previous_size": self.previous_size, "new_size": self.new_size,
                "backup_created": self.backup_created}


@dataclass(frozen=True, kw_only=True)
class FilesystemDeleteResult(FilesystemResult):
    """Result of a guarded delete."""

    was_directory: bool
    entries_removed: int
    quarantined: bool
    quarantine_id: str | None

    def to_dict(self) -> dict[str, Any]:
        return {**super().to_dict(), "was_directory": self.was_directory,
                "entries_removed": self.entries_removed,
                "quarantined": self.quarantined,
                "quarantine_id": self.quarantine_id}


@dataclass(frozen=True, kw_only=True)
class FilesystemMkdirResult(FilesystemResult):
    """Result of a guarded mkdir."""

    directories_created: tuple[str, ...]
    already_existed: bool

    def to_dict(self) -> dict[str, Any]:
        return {**super().to_dict(),
                "directories_created": list(self.directories_created),
                "already_existed": self.already_existed}


@dataclass(frozen=True, kw_only=True)
class FilesystemRenameResult(FilesystemResult):
    """Result of a guarded rename."""

    overwrote: bool
    quarantined_destination: bool

    def to_dict(self) -> dict[str, Any]:
        return {**super().to_dict(), "overwrote": self.overwrote,
                "quarantined_destination": self.quarantined_destination}


@dataclass(frozen=True, kw_only=True)
class FilesystemMoveResult(FilesystemResult):
    """Result of a guarded move."""

    overwrote: bool
    quarantined_destination: bool
    entries_moved: int

    def to_dict(self) -> dict[str, Any]:
        return {**super().to_dict(), "overwrote": self.overwrote,
                "quarantined_destination": self.quarantined_destination,
                "entries_moved": self.entries_moved}
