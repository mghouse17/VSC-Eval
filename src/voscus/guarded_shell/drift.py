"""Bounded, honest filesystem-drift observation (S7, M3).

Snapshots declared paths + a bounded working-directory manifest before and after
execution. Never follows symlinks (records identity only), skips special files,
and excludes internal/heavy regions (``.voscus``, ``.git``, virtualenvs,
dependency caches, build outputs). Coverage is reported honestly — a truncated or
excluded observation never implies "no drift occurred", only "none observed
within coverage".
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from voscus.guarded_shell.config import GuardedShellConfig
from voscus.guarded_shell.models import DriftCoverage, DriftResult

__all__ = ["DriftSnapshot", "capture", "diff"]

_EXCLUDED_DIR_NAMES = frozenset(
    {".voscus", ".git", "node_modules", ".venv", "venv", "__pycache__",
     ".mypy_cache", ".pytest_cache", "dist", "build", "target", ".tox"}
)

# signature: (object_type, size, mtime_ns)
_Signature = tuple[str, int | None, int | None]


@dataclass(frozen=True)
class DriftSnapshot:
    """A point-in-time signature map of the observed scope."""

    entries: dict[str, _Signature]
    truncated: bool = False
    excluded: bool = False
    scope_exists: bool = True


def _signature(path: str) -> _Signature:
    try:
        st = os.lstat(path)
    except OSError:
        return ("missing", None, None)
    mode = st.st_mode
    if os.path.islink(path):
        return ("symlink", None, None)
    if os.path.isfile(path):
        return ("file", st.st_size, st.st_mtime_ns)
    if os.path.isdir(path):
        return ("dir", None, st.st_mtime_ns)
    _ = mode
    return ("special", None, None)


def _rel(path: str, workspace_root: Path) -> str:
    try:
        return Path(path).relative_to(workspace_root).as_posix()
    except ValueError:
        return os.path.basename(path)


def capture(
    config: GuardedShellConfig,
    working_dir_abs: str,
    declared_abs_paths: tuple[str, ...],
) -> DriftSnapshot:
    """Capture a bounded, no-follow snapshot of declared paths + the workdir tree."""
    workspace_root = config.workspace_root
    entries: dict[str, _Signature] = {}
    excluded = False
    truncated = False

    for path in declared_abs_paths:
        entries[_rel(path, workspace_root)] = _signature(path)

    scope_exists = os.path.isdir(working_dir_abs)
    if scope_exists:
        stack = [working_dir_abs]
        while stack:
            current = stack.pop()
            try:
                with os.scandir(current) as it:
                    for entry in it:
                        if len(entries) >= config.max_drift_entries:
                            truncated = True
                            break
                        if entry.is_symlink():
                            entries[_rel(entry.path, workspace_root)] = ("symlink", None, None)
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if entry.name in _EXCLUDED_DIR_NAMES:
                                excluded = True
                                continue
                            entries[_rel(entry.path, workspace_root)] = _signature(entry.path)
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            entries[_rel(entry.path, workspace_root)] = _signature(entry.path)
                        else:
                            excluded = True  # special file: skipped, downgrades coverage
            except OSError:
                truncated = True
            if truncated:
                break
    return DriftSnapshot(
        entries=entries, truncated=truncated, excluded=excluded, scope_exists=scope_exists
    )


def diff(before: DriftSnapshot, after: DriftSnapshot) -> DriftResult:
    """Compare two snapshots into an honest DriftResult."""
    before_keys = set(before.entries)
    after_keys = set(after.entries)
    new = tuple(sorted(k for k in after_keys - before_keys if after.entries[k][0] != "missing"))
    deleted = tuple(sorted(before_keys - after_keys))
    modified = tuple(
        sorted(
            k for k in before_keys & after_keys if before.entries[k] != after.entries[k]
        )
    )
    truncated = before.truncated or after.truncated
    excluded = before.excluded or after.excluded
    if not (before.scope_exists and after.scope_exists):
        coverage = DriftCoverage.UNKNOWN
    elif truncated:
        coverage = DriftCoverage.PARTIAL
    elif excluded:
        coverage = DriftCoverage.TRACKED_PLUS_MANIFEST
    else:
        coverage = DriftCoverage.COMPLETE
    return DriftResult(
        drift_detected=bool(new or deleted or modified),
        drift_coverage=coverage,
        drift_truncated=truncated,
        new_paths=new,
        deleted_paths=deleted,
        modified_paths=modified,
    )
