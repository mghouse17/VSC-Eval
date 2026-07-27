"""Shared helpers for guarded shell tests."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

from voscus.capabilities import ActorIdentity
from voscus.db.store import connect_db, initialize_db
from voscus.guarded_files.git_inspector import GitCommandResult, GitInspector
from voscus.guarded_shell import GuardedShell, GuardedShellConfig

ACTOR = ActorIdentity(actor_type="agent", actor_id="agent-1")
APPROVER = ActorIdentity(actor_type="human", actor_id="approver-1")

PYEXE = os.path.realpath(sys.executable)
_EXE_SUFFIX = ".exe" if os.name == "nt" else ""


def not_a_repo_runner(_args: list[str], _cwd: str) -> GitCommandResult:
    return GitCommandResult(available=True, returncode=128, stdout="")


def make_inspector(runner=not_a_repo_runner) -> GitInspector:
    return GitInspector(runner)


def make_config(workspace: Path, **overrides) -> GuardedShellConfig:
    allowed = overrides.pop("allowed_executables", {os.path.normcase(PYEXE): None})
    return GuardedShellConfig.for_workspace(
        str(workspace), allowed_executables=allowed, **overrides
    )


def make_shell(workspace: Path, *, config=None, runner=not_a_repo_runner):
    """Return (GuardedShell, connection) over an in-memory DB."""
    conn = connect_db(":memory:")
    initialize_db(conn)
    cfg = config or make_config(workspace)
    shell = GuardedShell(conn, config=cfg, git_inspector=GitInspector(runner))
    return shell, conn


def make_trusted_copy(name: str, dest_dir: Path) -> str:
    """Copy the Python interpreter to ``dest_dir/name`` (a runnable trusted exe)."""
    target = dest_dir / f"{name}{_EXE_SUFFIX}"
    shutil.copy(PYEXE, target)
    if os.name != "nt":
        os.chmod(target, 0o755)
    return os.path.realpath(str(target))
