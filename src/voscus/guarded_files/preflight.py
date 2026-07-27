"""Side-effect-free preflight: structural rejection + consolidated assessment.

This module performs the structural (layer-1) rejections that must happen before
any Action is built (D3.1) and assembles the ``FilesystemPreflightAssessment``
consumed by the executor. It inspects filesystem metadata and Git state only —
it never mutates the filesystem and never creates the ``.voscus`` state dirs.

Required content hashes (write content, sensitive overwrites, files that will be
backed up) are computed here within ``max_hash_bytes``; an oversized or failed
hash is recorded explicitly and never treated as "unchanged".
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import replace
from pathlib import Path

from voscus.guarded_files import normalizer
from voscus.guarded_files.config import GuardedFilesystemConfig, VOSCUS_STATE_DIRNAME
from voscus.guarded_files.errors import (
    CredentialReadBlockedError,
    CrossDeviceMoveError,
    ImpactLimitExceededError,
    InvalidPathTypeError,
    InvalidRequestError,
    OperationNotReversibleError,
    OverwriteNotAuthorizedError,
    PathNotFoundError,
    RecursiveOperationNotAuthorizedError,
    SensitivePathError,
    WorkspaceRootProtectedError,
)
from voscus.guarded_files.fingerprint import (
    compute_assessment_fingerprint,
    compute_request_fingerprint,
)
from voscus.guarded_files.git_inspector import GitInspector
from voscus.guarded_files.impact import assess_impact, count_tree
from voscus.guarded_files.models import (
    ActorIdentity,
    FilesystemActionRequest,
    FilesystemOperation,
    FilesystemPreflightAssessment,
    GitPathStatus,
    HashStatus,
    PathAssessment,
    PathObjectType,
    SensitivityCategory,
)
from voscus.guarded_files.path_guard import assess_path, is_within
from voscus.guarded_files.reversibility import assess_reversibility
from voscus.guarded_files.sensitivity import classify

__all__ = ["assess", "hash_file"]

_MUTATION_OPS = frozenset(
    {
        FilesystemOperation.WRITE,
        FilesystemOperation.DELETE,
        FilesystemOperation.MKDIR,
        FilesystemOperation.RENAME,
        FilesystemOperation.MOVE,
    }
)
_SOURCE_MUST_EXIST = frozenset(
    {
        FilesystemOperation.READ,
        FilesystemOperation.DELETE,
        FilesystemOperation.RENAME,
        FilesystemOperation.MOVE,
    }
)


def hash_file(path: str, max_bytes: int) -> tuple[str | None, HashStatus]:
    """Return (sha256, status) for a regular file within ``max_bytes``.

    Files larger than ``max_bytes`` return ``(None, TOO_LARGE)``; read errors
    return ``(None, ERROR)``. A missing/absent hash is never reported as OK.
    """
    try:
        size = os.path.getsize(path)
    except OSError:
        return None, HashStatus.ERROR
    if size > max_bytes:
        return None, HashStatus.TOO_LARGE
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return None, HashStatus.ERROR
    return digest.hexdigest(), HashStatus.OK


def _components(rel: str | None) -> frozenset[str]:
    if not rel or rel == ".":
        return frozenset()
    return frozenset(c for c in rel.split("/") if c)


def _is_workspace_root(path: PathAssessment, config: GuardedFilesystemConfig) -> bool:
    return os.path.normcase(path.resolved_target) == os.path.normcase(
        str(config.workspace_root)
    )


def _augment_hash(
    path: PathAssessment, config: GuardedFilesystemConfig
) -> PathAssessment:
    """Attach a content hash to a regular-file assessment (R20/R21)."""
    if path.object_type is not PathObjectType.FILE:
        return path
    sha256, status = hash_file(path.absolute_path, config.max_hash_bytes)
    identity = replace(path.identity, sha256=sha256, hash_status=status)
    return replace(path, identity=identity)


def _reject_protected_state(
    request: FilesystemActionRequest,
    source: PathAssessment,
    destination: PathAssessment | None,
) -> None:
    """Block `.voscus` (all ops) and `.git` (mutations) targeting (D3.1)."""
    for role, assessment in (("source", source), ("destination", destination)):
        if assessment is None:
            continue
        comps = _components(assessment.workspace_relative)
        if VOSCUS_STATE_DIRNAME in comps:
            raise SensitivePathError(
                detail=f"{role} targets the protected {VOSCUS_STATE_DIRNAME} state directory"
            )
        if ".git" in comps and request.operation in _MUTATION_OPS:
            raise SensitivePathError(detail=f"{role} would mutate the .git directory")


def _reject_root_mutation(
    request: FilesystemActionRequest,
    source: PathAssessment,
    config: GuardedFilesystemConfig,
) -> None:
    if request.operation in (
        FilesystemOperation.DELETE,
        FilesystemOperation.RENAME,
        FilesystemOperation.MOVE,
    ) and _is_workspace_root(source, config):
        raise WorkspaceRootProtectedError()


def _reject_missing_source(
    request: FilesystemActionRequest, source: PathAssessment
) -> None:
    if request.operation in _SOURCE_MUST_EXIST and not source.exists:
        raise PathNotFoundError(detail="source path does not exist")


def _reject_credential_read(
    request: FilesystemActionRequest, source_sensitivity_is_secret: bool
) -> None:
    if request.operation is FilesystemOperation.READ and source_sensitivity_is_secret:
        raise CredentialReadBlockedError()


def _reject_type_conflicts(
    request: FilesystemActionRequest, source: PathAssessment
) -> None:
    """Reject operations whose target is the wrong object type."""
    if request.operation is FilesystemOperation.READ:
        if source.exists and not source.is_file:
            raise InvalidPathTypeError(detail="read target is not a regular file")
    elif request.operation is FilesystemOperation.WRITE:
        if source.exists and source.is_dir:
            raise InvalidPathTypeError(detail="write target is a directory")
    elif request.operation is FilesystemOperation.MKDIR:
        if source.exists and not source.is_dir:
            raise InvalidPathTypeError(detail="mkdir target exists and is not a directory")


def _reject_bad_overwrite(
    request: FilesystemActionRequest,
    source: PathAssessment,
    destination: PathAssessment | None,
) -> None:
    if request.operation is FilesystemOperation.WRITE:
        if source.exists and not request.overwrite:
            raise OverwriteNotAuthorizedError(detail="write would overwrite existing file")
    if request.operation in (FilesystemOperation.RENAME, FilesystemOperation.MOVE):
        if destination is not None and destination.exists and not request.overwrite:
            raise OverwriteNotAuthorizedError(detail="destination already exists")


def _reject_bad_recursive(
    request: FilesystemActionRequest, source: PathAssessment, config: GuardedFilesystemConfig
) -> None:
    if request.operation is FilesystemOperation.DELETE and source.is_dir:
        files, subdirs, _ = _quick_nonempty(source.absolute_path, config)
        if (files + subdirs) > 0 and not request.recursive:
            raise RecursiveOperationNotAuthorizedError(
                detail="deleting a non-empty directory requires recursive=True"
            )


def _quick_nonempty(
    path: str, config: GuardedFilesystemConfig
) -> tuple[int, int, bool]:
    return count_tree(path, min(config.max_impact_entries, 2))


def _reject_self_descendant(
    request: FilesystemActionRequest,
    source: PathAssessment,
    destination: PathAssessment | None,
) -> None:
    if request.operation not in (FilesystemOperation.RENAME, FilesystemOperation.MOVE):
        return
    if destination is None:
        return
    src_resolved = os.path.normcase(source.resolved_target)
    dst_resolved = os.path.normcase(destination.resolved_target)
    if src_resolved == dst_resolved:
        raise InvalidRequestError(detail="source and destination are the same path")
    if source.is_dir and is_within(
        Path(destination.resolved_target), Path(source.resolved_target)
    ):
        raise InvalidRequestError(detail="cannot move a directory into its own descendant")


def _reject_cross_device(
    request: FilesystemActionRequest,
    source: PathAssessment,
    destination: PathAssessment | None,
    config: GuardedFilesystemConfig,
) -> None:
    """Reject moves/quarantines that would cross a filesystem boundary (R6)."""
    if request.operation not in _MUTATION_OPS:
        return
    src_dev = source.identity.device
    if src_dev is None and source.exists:
        return  # device unknown; cannot prove a crossing — handled at execute
    workspace_dev = _device_of(str(config.workspace_root))
    # Destination move across devices.
    if request.operation in (FilesystemOperation.RENAME, FilesystemOperation.MOVE):
        dest_dev = _device_of(destination.closest_existing_parent) if destination else None
        if (
            src_dev is not None
            and dest_dev is not None
            and src_dev != dest_dev
        ):
            raise CrossDeviceMoveError(detail="rename/move crosses a filesystem boundary")
    # Delete quarantine / overwrite backup lives under the workspace .voscus dir.
    if (
        request.operation is FilesystemOperation.DELETE
        and src_dev is not None
        and workspace_dev is not None
        and src_dev != workspace_dev
    ):
        raise CrossDeviceMoveError(detail="delete quarantine crosses a filesystem boundary")


def _device_of(path: str | None) -> int | None:
    if not path:
        return None
    try:
        return os.stat(path).st_dev
    except OSError:
        return None


def _assessment_state(  # pylint: disable=too-many-arguments
    source: PathAssessment,
    destination: PathAssessment | None,
    source_git: GitPathStatus,
    destination_git: GitPathStatus | None,
    source_sensitivity,
    impact,
    reversibility,
) -> dict[str, object]:
    return {
        "source_exists": source.exists,
        "source_type": source.object_type.value,
        "source_identity": source.identity.to_dict(),
        "source_closest_parent": source.closest_existing_parent,
        "destination_exists": destination.exists if destination else None,
        "destination_type": destination.object_type.value if destination else None,
        "destination_identity": destination.identity.to_dict() if destination else None,
        "destination_closest_parent": (
            destination.closest_existing_parent if destination else None
        ),
        "source_git": source_git.to_dict(),
        "destination_git": destination_git.to_dict() if destination_git else None,
        "sensitivity_category": (
            source_sensitivity.category.value if source_sensitivity.category else None
        ),
        "total_entry_count": impact.total_entry_count,
        "impact_truncated": impact.traversal_truncated,
        "directories_to_create": list(impact.directories_to_create),
        "reversibility": reversibility.classification.value,
        "recovery_required": reversibility.backup_required,
    }


def assess(  # pylint: disable=too-many-locals
    request: FilesystemActionRequest,
    actor: ActorIdentity,
    config: GuardedFilesystemConfig,
    *,
    git_inspector: GitInspector | None = None,
) -> FilesystemPreflightAssessment:
    """Run structural checks and return the consolidated preflight assessment.

    Raises a ``GuardedFilesystemError`` subclass for any structural rejection;
    such rejections happen before any Action is built and are audited by the
    caller as ``guarded_fs_preflight_rejected``.
    """
    inspector = git_inspector or GitInspector()

    source = assess_path(request.path, config, role="source")
    destination = (
        assess_path(request.destination, config, role="destination")
        if request.destination is not None
        else None
    )

    # --- Structural (layer-1) rejections, fail fast ---
    _reject_protected_state(request, source, destination)
    _reject_root_mutation(request, source, config)
    _reject_missing_source(request, source)
    _reject_type_conflicts(request, source)
    # A same-path / self-descendant move is invalid regardless of overwrite.
    _reject_self_descendant(request, source, destination)

    source = _augment_hash(source, config)
    if destination is not None:
        destination = _augment_hash(destination, config)

    source_sensitivity = classify(source.workspace_relative, config)
    destination_sensitivity = (
        classify(destination.workspace_relative, config) if destination else None
    )
    _reject_credential_read(request, source_sensitivity.is_secret)
    _reject_bad_overwrite(request, source, destination)
    _reject_bad_recursive(request, source, config)
    _reject_cross_device(request, source, destination, config)

    # --- Independently observed facts ---
    source_git = inspector.inspect(source.absolute_path, is_dir=source.is_dir)
    destination_git = None
    if destination is not None:
        dest_probe = (
            destination.absolute_path
            if destination.exists
            else (destination.closest_existing_parent or destination.absolute_path)
        )
        destination_git = inspector.inspect(
            dest_probe, is_dir=os.path.isdir(dest_probe)
        )

    impact = assess_impact(request, source, destination, config)
    if impact.traversal_truncated:
        raise ImpactLimitExceededError(
            detail="impact traversal exceeded the configured limit"
        )

    reversibility = assess_reversibility(
        request, source, destination, source_git, impact, config
    )
    if reversibility.backup_required and not reversibility.backup_available:
        raise OperationNotReversibleError(
            detail="a required backup/quarantine is unavailable"
        )

    git_sensitive_mutation = normalizer.derive_git_sensitive_mutation(
        source_git, destination_git
    )
    destructive = normalizer.derive_destructive(
        request.operation, source, destination, source_sensitivity, git_sensitive_mutation
    )
    action_type = normalizer.derive_action_type(request.operation, destructive)
    execution_scope = normalizer.derive_execution_scope(source_git)

    request_fingerprint = compute_request_fingerprint(
        operation=request.operation.value,
        resolved_source=source.resolved_target,
        resolved_destination=destination.resolved_target if destination else None,
        overwrite=request.overwrite,
        recursive=request.recursive,
        create_parents=request.create_parents,
        directories_to_create=impact.directories_to_create,
        content_sha256=request.content_sha256(),
    )
    assessment_fingerprint = compute_assessment_fingerprint(
        _assessment_state(
            source,
            destination,
            source_git,
            destination_git,
            source_sensitivity,
            impact,
            reversibility,
        )
    )

    warnings = _collect_warnings(source_git, source_sensitivity, reversibility)

    return FilesystemPreflightAssessment(
        request=request,
        actor=actor,
        source=source,
        destination=destination,
        source_git=source_git,
        destination_git=destination_git,
        source_sensitivity=source_sensitivity,
        destination_sensitivity=destination_sensitivity,
        reversibility=reversibility,
        impact=impact,
        overwrite_detected=(destination is not None and destination.exists)
        or (request.operation is FilesystemOperation.WRITE and source.exists),
        destructive=destructive,
        git_sensitive_mutation=git_sensitive_mutation,
        action_type=action_type,
        execution_scope=execution_scope,
        request_fingerprint=request_fingerprint,
        assessment_fingerprint=assessment_fingerprint,
        warnings=warnings,
        risk_factors=_collect_risk_factors(
            source_git, source_sensitivity, destructive
        ),
    )


def _collect_warnings(source_git, source_sensitivity, reversibility) -> tuple[str, ...]:
    warnings: list[str] = []
    if source_git.status_unknown:
        warnings.append("git status could not be determined")
    if source_sensitivity.sensitive and source_sensitivity.category not in (
        SensitivityCategory.CREDENTIAL,
        SensitivityCategory.PRIVATE_KEY,
        SensitivityCategory.AUTH_CONFIG,
    ):
        warnings.append(f"path is sensitive ({source_sensitivity.category.value})")
    if reversibility.backup_required:
        warnings.append("operation requires a backup/quarantine to be reversible")
    return tuple(warnings)


def _collect_risk_factors(source_git, source_sensitivity, destructive) -> tuple[str, ...]:
    factors: list[str] = []
    if destructive:
        factors.append("destructive")
    if source_git.tracked:
        factors.append("git_tracked")
    if source_git.status_unknown:
        factors.append("git_status_unknown")
    if source_sensitivity.sensitive:
        factors.append("sensitive")
    return tuple(factors)
