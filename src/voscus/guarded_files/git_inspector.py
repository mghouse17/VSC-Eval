"""Fail-closed Git state inspection for guarded filesystem paths (D5, R17, R18).

Git is invoked with ``subprocess.run`` and an argument array (never
``shell=True``), always placing ``--`` before path arguments so a filename
beginning with ``-`` or containing spaces cannot be reinterpreted as a flag.

Trust posture: an unknown Git state is NEVER treated as "untracked and safe".
Three failure modes are distinguished — git missing, not-a-repository, and an
unexpected git error — and the last two map to ``status_unknown=True`` on a
per-path basis, which the normalizer escalates for mutations.
"""

from __future__ import annotations

import os
import subprocess  # nosec B404 - argument arrays only, never shell=True
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from voscus.guarded_files.models import GitPathStatus

__all__ = ["GitInspector", "GitCommandResult", "default_git_runner"]

_DEFAULT_TIMEOUT_SECONDS = 10.0


@dataclass(frozen=True)
class GitCommandResult:
    """Outcome of a single git invocation.

    ``available`` is False only when the git executable itself is missing.
    ``timed_out`` / ``error`` mark unexpected failures (distinct from a clean
    non-zero exit such as ``ls-files --error-unmatch`` returning 1).
    """

    available: bool
    returncode: int
    stdout: str
    timed_out: bool = False
    error: bool = False


GitRunner = Callable[[list[str], str], GitCommandResult]


def default_git_runner(args: list[str], cwd: str) -> GitCommandResult:
    """Run ``git <args>`` in ``cwd`` with a timeout; classify the outcome."""
    try:
        completed = subprocess.run(  # nosec B603 - fixed argv, no shell
            ["git", *args],
            cwd=cwd,
            capture_output=True,
            # These git subcommands never read stdin; closing it avoids blocking
            # on a prompt and a handle-duplication error under captured stdin.
            stdin=subprocess.DEVNULL,
            text=True,
            timeout=_DEFAULT_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError:
        return GitCommandResult(available=False, returncode=-1, stdout="")
    except subprocess.TimeoutExpired:
        return GitCommandResult(
            available=True, returncode=-1, stdout="", timed_out=True, error=True
        )
    except OSError:
        return GitCommandResult(
            available=True, returncode=-1, stdout="", error=True
        )
    return GitCommandResult(
        available=True, returncode=completed.returncode, stdout=completed.stdout
    )


class GitInspector:
    """Inspects the Git state of paths, failing closed on any uncertainty."""

    def __init__(self, runner: GitRunner = default_git_runner) -> None:
        self._runner = runner

    def repository_root(self, start_dir: str) -> tuple[bool, str | None, bool]:
        """Return (repository_detected, repo_root, unknown).

        ``unknown`` is True when git is missing or errored unexpectedly; in that
        case ``repository_detected`` is False and callers must fail closed.
        """
        result = self._runner(["rev-parse", "--show-toplevel"], start_dir)
        if not result.available or result.error:
            return False, None, True
        if result.returncode != 0:
            # 128 == "not a git repository"; any other clean non-zero is unknown.
            if result.returncode == 128:
                return False, None, False
            return False, None, True
        root = result.stdout.strip()
        if not root:
            return False, None, True
        return True, os.path.normpath(root), False

    def inspect(  # pylint: disable=too-many-locals
        self, absolute_path: str, *, is_dir: bool
    ) -> GitPathStatus:
        """Return the Git status of a single path (fail-closed on uncertainty)."""
        start_dir = absolute_path if is_dir else str(Path(absolute_path).parent)
        detected, repo_root, unknown = self.repository_root(start_dir)
        if unknown:
            return GitPathStatus(repository_detected=False, status_unknown=True)
        if not detected or repo_root is None:
            return GitPathStatus(repository_detected=False)

        rel = os.path.relpath(absolute_path, repo_root)
        tracked, tracked_unknown = self._is_tracked(repo_root, rel)
        ignored, ignored_unknown = self._is_ignored(repo_root, rel)
        modified, staged, untracked, status_unknown = self._working_status(
            repo_root, rel
        )
        descendant_count = 0
        if is_dir:
            descendant_count, count_unknown = self._tracked_descendant_count(
                repo_root, rel
            )
        else:
            count_unknown = False

        any_unknown = (
            tracked_unknown or ignored_unknown or status_unknown or count_unknown
        )
        return GitPathStatus(
            repository_detected=True,
            tracked=tracked,
            modified=modified,
            staged=staged,
            untracked=untracked,
            ignored=ignored,
            status_unknown=any_unknown,
            tracked_descendant_count=descendant_count,
        )

    def _is_tracked(self, repo_root: str, rel: str) -> tuple[bool, bool]:
        result = self._runner(
            ["ls-files", "--error-unmatch", "--", rel], repo_root
        )
        if not result.available or result.error:
            return False, True
        if result.returncode == 0:
            return True, False
        if result.returncode == 1:
            return False, False
        return False, True

    def _is_ignored(self, repo_root: str, rel: str) -> tuple[bool, bool]:
        result = self._runner(["check-ignore", "--", rel], repo_root)
        if not result.available or result.error:
            return False, True
        if result.returncode == 0:
            return True, False
        if result.returncode == 1:
            return False, False
        return False, True

    def _working_status(
        self, repo_root: str, rel: str
    ) -> tuple[bool, bool, bool, bool]:
        result = self._runner(
            ["status", "--porcelain=v1", "--", rel], repo_root
        )
        if not result.available or result.error or result.returncode != 0:
            return False, False, False, True
        modified = staged = untracked = False
        for line in result.stdout.splitlines():
            if len(line) < 2:
                continue
            index_status, worktree_status = line[0], line[1]
            if line.startswith("??"):
                untracked = True
                continue
            if index_status not in (" ", "?"):
                staged = True
            if worktree_status not in (" ", "?"):
                modified = True
        return modified, staged, untracked, False

    def _tracked_descendant_count(
        self, repo_root: str, rel: str
    ) -> tuple[int, bool]:
        result = self._runner(["ls-files", "--", rel], repo_root)
        if not result.available or result.error or result.returncode != 0:
            return 0, True
        return sum(1 for line in result.stdout.splitlines() if line.strip()), False
