"""Shared helpers for guarded filesystem tests.

Provides a deterministic (injected) Git runner so unit tests never depend on a
real repository, a real-``git`` temp-repo helper for the integration tests, and a
factory that wires a ``GuardedFilesystem`` over a temp workspace + in-memory DB.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from voscus.db.store import connect_db, initialize_db
from voscus.guarded_files import (
    ActorIdentity,
    GuardedFilesystem,
    GuardedFilesystemConfig,
)
from voscus.guarded_files.git_inspector import GitCommandResult, GitInspector
from tests.subprocess_support import run_isolated

AGENT = ActorIdentity(actor_type="agent", actor_id="agent-1")
APPROVER = ActorIdentity(actor_type="human", actor_id="approver-1")

GIT_AVAILABLE = shutil.which("git") is not None


def not_a_repo_runner(_args: list[str], _cwd: str) -> GitCommandResult:
    """Every git call reports 'not a git repository' (exit 128)."""
    return GitCommandResult(available=True, returncode=128, stdout="")


def git_missing_runner(_args: list[str], _cwd: str) -> GitCommandResult:
    """Git executable is missing."""
    return GitCommandResult(available=False, returncode=-1, stdout="")


def git_error_runner(_args: list[str], _cwd: str) -> GitCommandResult:
    """Every git call errors unexpectedly (e.g. timeout)."""
    return GitCommandResult(available=True, returncode=-1, stdout="", error=True)


class ScriptedGitRunner:
    """A git runner scripted by subcommand for deterministic status tests."""

    def __init__(
        self,
        *,
        toplevel: str,
        tracked: bool = False,
        modified: bool = False,
        staged: bool = False,
        ignored: bool = False,
        descendant_count: int = 0,
    ) -> None:
        self._toplevel = toplevel
        self._tracked = tracked
        self._modified = modified
        self._staged = staged
        self._ignored = ignored
        self._descendant_count = descendant_count

    def __call__(self, args: list[str], _cwd: str) -> GitCommandResult:
        if args[:2] == ["rev-parse", "--show-toplevel"]:
            return GitCommandResult(True, 0, self._toplevel + "\n")
        if args[0] == "ls-files" and "--error-unmatch" in args:
            return GitCommandResult(True, 0 if self._tracked else 1, "")
        if args[0] == "check-ignore":
            return GitCommandResult(True, 0 if self._ignored else 1, "")
        if args[0] == "status":
            if not (self._modified or self._staged):
                return GitCommandResult(True, 0, "")
            index = "M" if self._staged else " "
            worktree = "M" if self._modified else " "
            return GitCommandResult(True, 0, f"{index}{worktree} file\n")
        if args[0] == "ls-files":
            lines = "\n".join(f"f{i}" for i in range(self._descendant_count))
            return GitCommandResult(True, 0, lines)
        return GitCommandResult(True, 0, "")


def make_config(workspace: Path, **overrides: object) -> GuardedFilesystemConfig:
    """Build a GuardedFilesystemConfig for a temp workspace."""
    return GuardedFilesystemConfig.for_workspace(str(workspace), **overrides)


def make_gfs(
    workspace: Path,
    *,
    runner=not_a_repo_runner,
    config: GuardedFilesystemConfig | None = None,
    clock=None,
):
    """Return (GuardedFilesystem, sqlite connection) over an in-memory DB."""
    conn = connect_db(":memory:")
    initialize_db(conn)
    cfg = config or make_config(workspace)
    gfs = GuardedFilesystem(
        conn,
        config=cfg,
        git_inspector=GitInspector(runner),
        clock=clock,
    )
    return gfs, conn


def executor_of(gfs: GuardedFilesystem):
    """The FilesystemExecutor the facade drives, for fault injection.

    The facade no longer owns an executor — it delegates to the runtime, and the
    runtime connector owns it. Tests that inject execution faults reach it here
    so that coupling to internals lives in one place.
    """
    _runtime, connector = gfs._runtime()  # pylint: disable=protected-access
    return connector._executor  # pylint: disable=protected-access


def _git(path: Path, *args: str) -> None:
    run_isolated(["git", *args], cwd=path)


def make_git_repo(path: Path) -> None:
    """Initialize a real git repository at ``path`` (integration tests only)."""
    _git(path, "init", "-q")
    _git(path, "config", "user.email", "t@t.test")
    _git(path, "config", "user.name", "Test")


def git_add_commit(path: Path, *files: str) -> None:
    """git add + commit the given files in a real repo."""
    _git(path, "add", *files)
    _git(path, "commit", "-q", "-m", "x")
