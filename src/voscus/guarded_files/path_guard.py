"""Workspace containment and symlink/special-file rejection (D4).

Containment is decided on fully-resolved, case-normalized paths using
``Path.relative_to`` — never a string prefix (which would accept a sibling like
``/workspace2``). Paths that do not yet exist are resolved by walking to the
closest existing ancestor with ``os.path.realpath`` and re-joining the remaining
components, so a non-existent destination cannot escape via a symlinked parent.

Phase-1 symlink policy is REJECT: a path whose target, or any existing
intermediate component, is a symbolic link is refused (R13). Special files
(sockets/FIFOs/devices) are refused. Only metadata is inspected here — this
module never mutates the filesystem.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path, PurePath

from voscus.guarded_files.config import GuardedFilesystemConfig
from voscus.guarded_files.errors import (
    SpecialFileError,
    SymlinkEscapeError,
    WorkspaceEscapeError,
)
from voscus.guarded_files.models import HashStatus, PathAssessment, PathIdentity, PathObjectType

__all__ = ["assess_path", "relative_to_workspace", "is_within"]


def _normcase(path: str) -> str:
    """Case-normalize for containment comparison on case-insensitive systems."""
    return os.path.normcase(path)


def relative_to_workspace(
    absolute_path: Path, workspace_root: Path
) -> str | None:
    """Return the POSIX workspace-relative path, or None if outside.

    Comparison is on case-normalized resolved strings so ``/workspace2`` is never
    accepted as inside ``/workspace``.
    """
    try:
        rel = PurePath(_normcase(str(absolute_path))).relative_to(
            _normcase(str(workspace_root))
        )
    except ValueError:
        return None
    # Recompute the *display* relative path from the real (non-normcased) parts
    # so callers get correct-case output while containment used normcase.
    try:
        display_rel = absolute_path.relative_to(workspace_root)
    except ValueError:
        # Case-insensitive match but case-sensitive mismatch: still contained.
        return rel.as_posix()
    return display_rel.as_posix() if display_rel.parts else "."


def is_within(absolute_path: Path, workspace_root: Path) -> bool:
    """True if absolute_path is the workspace root or strictly inside it."""
    norm_child = _normcase(str(absolute_path))
    norm_root = _normcase(str(workspace_root))
    if norm_child == norm_root:
        return True
    try:
        PurePath(norm_child).relative_to(norm_root)
    except ValueError:
        return False
    return True


def _closest_existing_ancestor(path: Path) -> tuple[Path, list[str]]:
    """Return (closest existing ancestor, remaining components below it).

    Walks upward until an existing path is found; the anchor is guaranteed to
    exist (worst case the filesystem root).
    """
    remaining: list[str] = []
    current = path
    while True:
        if os.path.lexists(current):
            return current, list(reversed(remaining))
        parent = current.parent
        if parent == current:
            # Reached the anchor (root); return it with everything collected.
            return current, list(reversed(remaining))
        remaining.append(current.name)
        current = parent


def _reject_symlinked_components(
    anchor: Path, workspace_root: Path, *, allow_symlinks: bool
) -> None:
    """Reject if the anchor or any of its ancestors up to the workspace is a symlink.

    The anchor is the closest existing ancestor of the requested path; every
    existing component from the workspace root down to it must be a real
    directory, otherwise a symlinked parent could redirect the operation.
    """
    if allow_symlinks:
        return
    # Walk from anchor up to (but not past) the workspace root.
    current = anchor
    root_norm = _normcase(str(workspace_root))
    while True:
        if os.path.islink(current):
            raise SymlinkEscapeError(
                detail=f"symlinked path component: {current.name}"
            )
        if _normcase(str(current)) == root_norm:
            break
        parent = current.parent
        if parent == current:
            break
        current = parent


def _resolve_non_following(path: Path) -> Path:
    """Resolve a path to an absolute location without following a final symlink.

    The closest existing ancestor is resolved with ``realpath`` (following any
    symlinks *among existing dirs*, which are separately rejected), then the
    non-existent tail is appended verbatim.
    """
    anchor, remaining = _closest_existing_ancestor(path)
    resolved_anchor = Path(os.path.realpath(anchor))
    if remaining:
        return resolved_anchor.joinpath(*remaining)
    return resolved_anchor


def _object_type(path: Path) -> PathObjectType:
    """Classify the object type of an existing (possibly symlink) path."""
    if os.path.islink(path):
        return PathObjectType.SYMLINK
    try:
        st = os.stat(path, follow_symlinks=False)
    except OSError:
        return PathObjectType.MISSING
    mode = st.st_mode
    if stat.S_ISREG(mode):
        return PathObjectType.FILE
    if stat.S_ISDIR(mode):
        return PathObjectType.DIRECTORY
    return PathObjectType.SPECIAL


def _build_identity(path: Path, object_type: PathObjectType) -> PathIdentity:
    """Build a type-aware identity from lstat metadata (no hashing here)."""
    if object_type is PathObjectType.MISSING:
        return PathIdentity(object_type=object_type, exists=False)
    try:
        st = os.stat(path, follow_symlinks=False)
    except OSError:
        return PathIdentity(object_type=PathObjectType.MISSING, exists=False)
    device = getattr(st, "st_dev", None)
    inode = getattr(st, "st_ino", None)
    return PathIdentity(
        object_type=object_type,
        exists=True,
        device=device if device else None,
        inode=inode if inode else None,
        size=st.st_size if object_type is PathObjectType.FILE else None,
        mtime_ns=st.st_mtime_ns,
        sha256=None,
        hash_status=HashStatus.NOT_APPLICABLE,
        nlink=getattr(st, "st_nlink", None),
    )


def assess_path(  # pylint: disable=too-many-locals
    raw_path: str,
    config: GuardedFilesystemConfig,
    *,
    role: str = "source",
) -> PathAssessment:
    """Resolve and classify ``raw_path`` relative to the workspace root.

    Raises ``WorkspaceEscapeError`` if the resolved path is outside the
    workspace, ``SymlinkEscapeError`` for a symlinked target or intermediate
    component, and ``SpecialFileError`` for a socket/FIFO/device. ``role`` is
    used only for internal error detail.
    """
    workspace_root = config.workspace_root
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = workspace_root / candidate
    # Collapse redundant components (., ..) lexically first.
    lexical = Path(os.path.normpath(str(candidate)))

    # Preserve the policy-specific failure before resolving the final target.
    # realpath() follows an existing final symlink, which can otherwise turn a
    # prohibited symlink into the less precise "outside workspace" result.
    exists = os.path.lexists(lexical)
    is_symlink = os.path.islink(lexical)
    if is_symlink and not config.allow_symlinks:
        raise SymlinkEscapeError(detail=f"{role} is a symbolic link")

    resolved = _resolve_non_following(lexical)
    if not is_within(resolved, workspace_root):
        raise WorkspaceEscapeError(detail=f"{role} resolves outside workspace")

    anchor, _ = _closest_existing_ancestor(lexical)
    if not is_within(Path(os.path.realpath(anchor)), workspace_root):
        raise WorkspaceEscapeError(detail=f"{role} anchor resolves outside workspace")
    _reject_symlinked_components(
        anchor, workspace_root, allow_symlinks=config.allow_symlinks
    )

    object_type = _object_type(lexical) if exists else PathObjectType.MISSING
    if object_type is PathObjectType.SPECIAL:
        raise SpecialFileError(detail=f"{role} is a special file")

    parent = lexical.parent
    parent_exists = os.path.isdir(parent)
    closest_parent = None
    if not exists:
        closest_anchor, _ = _closest_existing_ancestor(lexical)
        closest_parent = str(closest_anchor)

    workspace_relative = relative_to_workspace(resolved, workspace_root)
    identity = _build_identity(lexical, object_type)

    return PathAssessment(
        requested_path=raw_path,
        absolute_path=str(lexical),
        workspace_root=str(workspace_root),
        workspace_relative=workspace_relative,
        inside_workspace=True,
        exists=exists,
        is_symlink=is_symlink,
        is_file=object_type is PathObjectType.FILE,
        is_dir=object_type is PathObjectType.DIRECTORY,
        is_special=object_type is PathObjectType.SPECIAL,
        parent_exists=parent_exists,
        resolved_target=str(resolved),
        object_type=object_type,
        identity=identity,
        closest_existing_parent=closest_parent,
    )
