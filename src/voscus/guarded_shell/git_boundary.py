"""Structural denial of Git invoked through the generic shell facade.

Git has configuration, aliases, hooks, filters, pagers, optional index refreshes,
and plumbing commands that make a durable read-only shell allowlist impractical.
The typed guarded Git capability is therefore the sole Git process boundary.
"""

from __future__ import annotations

import os
import shutil

from voscus.guarded_shell.errors import GitShellMutationDeniedError
from voscus.guarded_shell.executable import hash_file

__all__ = ["reject_unsafe_git_invocation"]

_EXECUTABLE_SUFFIXES = (".exe", ".bat", ".cmd", ".com")


def _basename(executable: str) -> str:
    name = os.path.basename(executable).lower()
    for suffix in _EXECUTABLE_SUFFIXES:
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def reject_unsafe_git_invocation(
    resolved_executable: str,
    _arguments: tuple[str, ...],
    *,
    executable_sha256: str | None,
    max_hash_bytes: int,
) -> None:
    """Reject a canonically resolved Git executable before policy or spawn.

    Denying the entire Git CLI here prevents mutations via aliases, global
    options, local configuration, read commands with optional index writes, and
    mutation-capable plumbing. Commit and push use ``GuardedGit`` instead.
    """
    if _basename(resolved_executable) == "git":
        raise GitShellMutationDeniedError(detail="git is reserved for GuardedGit")

    known_git = shutil.which("git")
    same_path = bool(
        known_git
        and os.path.normcase(os.path.realpath(known_git))
        == os.path.normcase(os.path.realpath(resolved_executable))
    )
    same_content = False
    if known_git and executable_sha256:
        known_sha256, status = hash_file(os.path.realpath(known_git), max_hash_bytes)
        same_content = status == "ok" and known_sha256 == executable_sha256
    if same_path or same_content:
        raise GitShellMutationDeniedError(detail="git is reserved for GuardedGit")
