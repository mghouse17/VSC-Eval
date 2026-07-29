"""Force-push / history-rewrite / permission facts from a parsed shell command (O6).

Inspects the guarded shell's **canonical** ``(executable, argv)`` — never re-splitting
raw shell text. High-signal only: git force-push and history-rewrite subcommands, and
a narrow set of privilege commands. Consistent with guarded_git's force-push ESCALATE.
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass
from typing import Sequence

__all__ = ["ShellAnalysis", "analyze_command"]

_FORCE_FLAGS = frozenset({"--force", "-f"})
_HISTORY_SUBCOMMANDS = frozenset({"rebase", "filter-branch", "filter-repo"})
_PRIVILEGE_EXECUTABLES = frozenset({"sudo", "doas", "setcap", "chown", "chgrp"})


@dataclass(frozen=True)
class ShellAnalysis:
    """Trusted facts derived from a parsed shell command."""

    force_push: bool = False
    history_rewrite: bool = False
    permission_signal: bool = False


def _basename(executable: str) -> str:
    base = posixpath.basename(executable.replace("\\", "/")).lower()
    for suffix in (".exe", ".cmd", ".bat", ".com"):
        if base.endswith(suffix):
            return base[: -len(suffix)]
    return base


def analyze_command(executable: str, argv: Sequence[str]) -> ShellAnalysis:
    """Derive force-push / history-rewrite / permission facts from a parsed command."""
    name = _basename(executable)
    args = [str(a) for a in argv]
    lowered = [a.lower() for a in args]

    if name == "git":
        return _analyze_git(lowered)
    if name in _PRIVILEGE_EXECUTABLES:
        return ShellAnalysis(permission_signal=True)
    if name in {"chmod"}:
        risky = any(tok in {"-r", "-rf", "777", "a+rwx", "+s", "u+s"} or tok.endswith("777")
                    for tok in lowered)
        return ShellAnalysis(permission_signal=risky)
    return ShellAnalysis()


def _analyze_git(args: list[str]) -> ShellAnalysis:
    subcommand = next((a for a in args if not a.startswith("-")), None)
    force = any(a in _FORCE_FLAGS or a.startswith("--force-with-lease") or a == "--mirror"
                for a in args)
    force_push = subcommand == "push" and force
    history_rewrite = (
        subcommand in _HISTORY_SUBCOMMANDS
        or (subcommand == "reset" and "--hard" in args)
        or (subcommand == "commit" and "--amend" in args)
        or force_push
    )
    return ShellAnalysis(force_push=force_push, history_rewrite=history_rewrite)
