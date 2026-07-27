"""Bounded, fail-closed impact counting (D7, R14, R19).

Directory traversal uses ``os.scandir`` and never follows symlinks. When the
entry count reaches the configured limit the traversal stops and
``traversal_truncated`` is set — the caller treats a truncated count as unsafe
(structural block), never as "small enough".

For ``mkdir create_parents=True`` every missing parent directory is enumerated
into ``directories_to_create`` and counts toward the total, so the authorization
fingerprint binds the exact set of directories that will be created.
"""

from __future__ import annotations

import os
from pathlib import Path

from voscus.guarded_files.config import GuardedFilesystemConfig
from voscus.guarded_files.models import (
    FilesystemActionRequest,
    FilesystemOperation,
    ImpactAssessment,
    PathAssessment,
)

__all__ = ["assess_impact", "count_tree"]


def count_tree(root: str, limit: int) -> tuple[int, int, bool]:
    """Count (files, directories) strictly under ``root`` without following symlinks.

    ``root`` itself is not counted. Returns ``(file_count, dir_count, truncated)``;
    ``truncated`` is True if the limit was reached before the walk completed.
    """
    files = 0
    dirs = 0
    stack: list[str] = [root]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    if files + dirs >= limit:
                        return files, dirs, True
                    # Never follow symlinks: a symlinked dir is counted as a
                    # single entry, not descended into.
                    if entry.is_symlink():
                        files += 1
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        dirs += 1
                        stack.append(entry.path)
                    else:
                        files += 1
        except OSError:
            # Unreadable subtree: fail closed by marking the walk truncated so
            # the operation cannot be treated as fully assessed.
            return files, dirs, True
    return files, dirs, False


def _directories_to_create(
    source: PathAssessment, config: GuardedFilesystemConfig, *, create_parents: bool
) -> tuple[str, ...]:
    """Return workspace-relative dirs that a mkdir would create (outermost first)."""
    if source.exists:
        return ()
    target = Path(source.absolute_path)
    to_create: list[Path] = []
    current = target
    while not os.path.lexists(current):
        to_create.append(current)
        parent = current.parent
        if parent == current:
            break
        current = parent
    # Outermost-first order.
    to_create.reverse()
    if not create_parents:
        # Only the leaf is created; parents must already exist.
        to_create = [target]
    workspace_root = config.workspace_root
    result: list[str] = []
    for path in to_create:
        try:
            result.append(path.relative_to(workspace_root).as_posix())
        except ValueError:
            result.append(path.name)
    return tuple(result)


def assess_impact(
    request: FilesystemActionRequest,
    source: PathAssessment,
    _destination: PathAssessment | None,
    config: GuardedFilesystemConfig,
) -> ImpactAssessment:
    """Compute a bounded impact assessment for the requested operation.

    ``_destination`` is accepted for signature symmetry with the other preflight
    stages; source-tree counting is what bounds impact for every operation.
    """
    limit = config.max_impact_entries
    operation = request.operation

    if operation is FilesystemOperation.MKDIR:
        dirs = _directories_to_create(
            source, config, create_parents=request.create_parents
        )
        return ImpactAssessment(
            direct_path_count=len(dirs),
            directories_to_create=dirs,
        )

    if operation in (FilesystemOperation.READ, FilesystemOperation.WRITE):
        return ImpactAssessment(direct_path_count=1)

    # delete / rename / move: count the source subtree when it is a directory.
    if source.is_dir:
        files, subdirs, truncated = count_tree(source.absolute_path, limit)
        return ImpactAssessment(
            direct_path_count=1,
            descendant_file_count=files,
            descendant_directory_count=subdirs,
            traversal_truncated=truncated,
        )
    return ImpactAssessment(direct_path_count=1)
