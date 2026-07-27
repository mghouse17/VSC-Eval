"""Reversibility and recovery-requirement classification (D9/R6, R21).

Maps each operation, given its observed source/destination and impact, to a
``ReversibilityClass`` and whether a backup/quarantine is required and available.
A truncated impact assessment yields ``UNKNOWN`` (never assumed reversible), and
an unavailable required backup produces a not-reversible result the executor
refuses.
"""

from __future__ import annotations

from voscus.guarded_files.config import GuardedFilesystemConfig
from voscus.guarded_files.models import (
    FilesystemActionRequest,
    FilesystemOperation,
    GitPathStatus,
    ImpactAssessment,
    PathAssessment,
    ReversibilityAssessment,
    ReversibilityClass,
)

__all__ = ["assess_reversibility"]


def _overwrites(destination: PathAssessment | None) -> bool:
    return destination is not None and destination.exists


def assess_reversibility(  # pylint: disable=too-many-arguments,too-many-return-statements
    request: FilesystemActionRequest,
    source: PathAssessment,
    destination: PathAssessment | None,
    source_git: GitPathStatus,
    impact: ImpactAssessment,
    config: GuardedFilesystemConfig,
) -> ReversibilityAssessment:
    """Classify the reversibility of the requested operation."""
    operation = request.operation

    if impact.traversal_truncated:
        return ReversibilityAssessment(
            classification=ReversibilityClass.UNKNOWN,
            backup_required=True,
            backup_available=False,
            reason="Impact could not be fully assessed (traversal truncated).",
        )

    if operation is FilesystemOperation.READ:
        return ReversibilityAssessment(
            classification=ReversibilityClass.FULLY_REVERSIBLE,
            backup_required=False,
            backup_available=True,
            reason="Reads do not mutate the filesystem.",
        )

    if operation is FilesystemOperation.MKDIR:
        return ReversibilityAssessment(
            classification=ReversibilityClass.FULLY_REVERSIBLE,
            backup_required=False,
            backup_available=True,
            reason="Directory creation is reversed by removing the new directories.",
        )

    if operation is FilesystemOperation.WRITE:
        if not source.exists:
            return ReversibilityAssessment(
                classification=ReversibilityClass.FULLY_REVERSIBLE,
                backup_required=False,
                backup_available=True,
                reason="Creating a new file is reversed by deleting it.",
            )
        return ReversibilityAssessment(
            classification=ReversibilityClass.REVERSIBLE_WITH_BACKUP,
            backup_required=True,
            backup_available=config.backup_enabled,
            reason="Overwriting an existing file requires a captured backup.",
        )

    if operation is FilesystemOperation.DELETE:
        tracked_modified = source_git.tracked and (
            source_git.modified or source_git.staged
        )
        reason = (
            "Deleting a modified tracked path requires a quarantine snapshot."
            if tracked_modified
            else "Deletion is recoverable from the workspace quarantine."
        )
        return ReversibilityAssessment(
            classification=ReversibilityClass.REVERSIBLE_WITH_BACKUP,
            backup_required=True,
            backup_available=config.quarantine_enabled,
            reason=reason,
        )

    # rename / move
    if _overwrites(destination):
        return ReversibilityAssessment(
            classification=ReversibilityClass.REVERSIBLE_WITH_BACKUP,
            backup_required=True,
            backup_available=config.quarantine_enabled,
            reason="Overwriting the destination requires quarantining it first.",
        )
    return ReversibilityAssessment(
        classification=ReversibilityClass.FULLY_REVERSIBLE,
        backup_required=False,
        backup_available=True,
        reason="Moving to a free destination is reversed by moving back.",
    )
