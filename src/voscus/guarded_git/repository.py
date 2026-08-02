"""Fail-closed Git repository inspection for the guarded git capability (D2).

Reuses the ``GitCommandResult``/``GitRunner`` abstraction from
``voscus.guarded_files.git_inspector`` (fixed git binary, argv only, never
``shell=True``, ``stdin=DEVNULL``, per-call timeout, ``128 => not-a-repo``, error
=> unknown). Every read fails closed: an unverifiable fact sets ``unknown`` so the
caller escalates rather than silently allowing.

The runner built here additionally disables all interactive credential prompts
(``GIT_TERMINAL_PROMPT=0``, no askpass, empty credential helper) so a network
``ls-remote`` can never block on a password.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess  # nosec B404 - argument arrays only, never shell=True
from dataclasses import dataclass
from typing import Callable

from voscus.guarded_files.git_inspector import GitCommandResult, GitRunner
from voscus.guarded_git.transport_security import safe_git_environment

__all__ = [
    "GitRepositoryInspector",
    "StagedSummary",
    "make_git_runner",
    "GitCommandResult",
]

# git rev-parse returns 128 for "not a repository"; other non-zero is unknown.
_NOT_A_REPO_RC = 128


@dataclass(frozen=True)
# pylint: disable=too-many-instance-attributes
class StagedSummary:
    """Independently observed summary of the staged index vs HEAD."""

    files_changed: int
    insertions: int
    deletions: int
    added: int
    deleted: int
    renamed: int
    binary_files: int
    paths: tuple[str, ...]
    unknown: bool = False


def make_git_runner(
    executable: str, *, timeout_seconds: float, output_limit: int,
    https_token_file: os.PathLike[str] | None = None,
    askpass_executable: os.PathLike[str] | None = None,
) -> GitRunner:
    """Build a fail-closed, no-prompt git runner bound to a fixed executable."""

    def _run(args: list[str], cwd: str) -> GitCommandResult:
        env = safe_git_environment(
            https_token_file=(
                None if https_token_file is None else Path(https_token_file)
            ),
            askpass_executable=(
                None if askpass_executable is None else Path(askpass_executable)
            ),
        )
        try:
            completed = subprocess.run(  # nosec B603 - fixed argv, no shell
                [executable, *args],
                cwd=cwd, capture_output=True, stdin=subprocess.DEVNULL,
                text=True, timeout=timeout_seconds, check=False, env=env,
            )
        except FileNotFoundError:
            return GitCommandResult(available=False, returncode=-1, stdout="")
        except subprocess.TimeoutExpired:
            return GitCommandResult(
                available=True, returncode=-1, stdout="", timed_out=True, error=True
            )
        except OSError:
            return GitCommandResult(available=True, returncode=-1, stdout="", error=True)
        if len(completed.stdout) > output_limit:
            return GitCommandResult(available=True, returncode=-1, stdout="", error=True)
        return GitCommandResult(
            available=True, returncode=completed.returncode, stdout=completed.stdout
        )

    return _run


class GitRepositoryInspector:
    """Inspects repository/remote state, failing closed on any uncertainty."""

    def __init__(self, runner: GitRunner) -> None:
        self._runner = runner

    # --- repository identity ---------------------------------------------------
    def repository_root(self, start_dir: str) -> tuple[bool, str | None, bool]:
        """Return (repository_detected, repo_root, unknown)."""
        result = self._runner(["rev-parse", "--show-toplevel"], start_dir)
        if not result.available or result.error:
            return False, None, True
        if result.returncode != 0:
            if result.returncode == _NOT_A_REPO_RC:
                return False, None, False
            return False, None, True
        root = result.stdout.strip()
        if not root:
            return False, None, True
        return True, os.path.normpath(root), False

    def current_branch(self, repo_root: str) -> tuple[str | None, bool, bool]:
        """Return (short_branch, detached, unknown).

        ``symbolic-ref -q --short HEAD`` yields the branch name (rc 0) or rc 1 when
        HEAD is detached; anything else is unknown (fail closed).
        """
        result = self._runner(["symbolic-ref", "-q", "--short", "HEAD"], repo_root)
        if not result.available or result.error:
            return None, False, True
        if result.returncode == 0:
            name = result.stdout.strip()
            return (name, False, False) if name else (None, False, True)
        if result.returncode == 1:
            return None, True, False
        return None, False, True

    def resolve_commit(self, repo_root: str, rev: str) -> tuple[str | None, bool]:
        """Resolve a revision to a commit OID. Return (oid, unknown).

        A cleanly-absent ref (rc 128) is (None, False); errors are (None, True)."""
        result = self._runner(["rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"], repo_root)
        if not result.available or result.error:
            return None, True
        if result.returncode == 0:
            oid = result.stdout.strip()
            return (oid, False) if oid else (None, True)
        if result.returncode == 1:
            return None, False  # cleanly absent (e.g. unborn branch)
        return None, True

    def head_tree(self, repo_root: str) -> tuple[str | None, bool]:
        """Resolve HEAD's tree OID. Return (tree_oid, unknown); unborn => (None, False)."""
        result = self._runner(["rev-parse", "--verify", "--quiet", "HEAD^{tree}"], repo_root)
        if not result.available or result.error:
            return None, True
        if result.returncode == 0:
            oid = result.stdout.strip()
            return (oid, False) if oid else (None, True)
        if result.returncode == 1:
            return None, False
        return None, True

    def write_tree(self, repo_root: str) -> tuple[str | None, bool]:
        """Write the current index to a tree object and return (tree_oid, unknown)."""
        result = self._runner(["write-tree"], repo_root)
        if not result.available or result.error or result.returncode != 0:
            return None, True
        oid = result.stdout.strip()
        return (oid, False) if oid else (None, True)

    def commit_parents(self, repo_root: str, oid: str) -> tuple[tuple[str, ...], bool]:
        """Read parent headers from the immutable commit object, without traversal."""
        result = self._runner(["cat-file", "commit", oid], repo_root)
        if not result.available or result.error or result.returncode != 0:
            return (), True
        parents: list[str] = []
        for line in result.stdout.splitlines():
            if not line:
                break
            if line.startswith("parent "):
                parent = line.removeprefix("parent ").strip()
                if not parent:
                    return (), True
                parents.append(parent)
        return tuple(parents), False

    # --- staged state ----------------------------------------------------------
    def staged_summary(self, repo_root: str) -> StagedSummary:  # pylint: disable=too-many-locals
        """Summarize the staged index vs HEAD (numstat + name-status), fail closed."""
        numstat = self._runner(
            ["diff", "--cached", "--no-ext-diff", "--no-textconv",
             "--numstat", "--find-renames", "-z"], repo_root
        )
        names = self._runner(
            ["diff", "--cached", "--no-ext-diff", "--no-textconv",
             "--name-status", "--find-renames", "-z"], repo_root
        )
        if any(r is None or not r.available or r.error or r.returncode != 0
               for r in (numstat, names)):
            return StagedSummary(0, 0, 0, 0, 0, 0, 0, (), unknown=True)
        insertions = deletions = binary_files = 0
        fields = [f for f in numstat.stdout.split("\0") if f]
        for field in fields:
            parts = field.split("\t")
            if len(parts) < 3:
                continue
            add, rem = parts[0], parts[1]
            if add == "-" or rem == "-":
                binary_files += 1
            else:
                insertions += _safe_int(add)
                deletions += _safe_int(rem)
        added, deleted, renamed, paths = _parse_name_status(names.stdout)
        return StagedSummary(
            files_changed=len(paths), insertions=insertions, deletions=deletions,
            added=added, deleted=deleted, renamed=renamed, binary_files=binary_files,
            paths=paths,
        )

    def staged_diff_text(self, repo_root: str) -> tuple[str, bool]:
        """Return the staged unified diff text + a fail-closed truncation flag.

        Machine-readable ``--unified=0 --no-color`` output. On any git error or an
        over-limit response (the runner caps output), returns ("", True) so the
        observer treats the scan as incomplete rather than fully safe.
        """
        result = self._runner(
            ["diff", "--cached", "--no-ext-diff", "--no-textconv",
             "--unified=0", "--no-color", "--find-renames"], repo_root
        )
        if not result.available or result.error or result.returncode != 0:
            return "", True
        return result.stdout, False

    # --- remote state ----------------------------------------------------------
    def remote_url(self, repo_root: str, remote: str) -> tuple[str | None, bool]:
        """Resolve the sole effective push URL. Multiple URLs fail closed."""
        result = self._runner(["remote", "get-url", "--push", "--all", remote], repo_root)
        if not result.available or result.error:
            return None, True
        if result.returncode == 0:
            urls = tuple(line.strip() for line in result.stdout.splitlines() if line.strip())
            return (urls[0], False) if len(urls) == 1 else (None, True)
        return None, True

    def unsafe_transport_configuration(self, repo_root: str) -> tuple[bool, bool]:
        """Return (unsafe, unknown) for local config that redirects/executes Git."""
        pattern = (
            r"^(url\..*\.(insteadof|pushinsteadof)|core\.(hookspath|fsmonitor|sshcommand)"
            r"|include\.path|includeif\..*\.path|credential\.helper"
            r"|remote\..*\.(proxy|receivepack|uploadpack|vcs)|core\.gitproxy"
            r"|diff\..*\.(command|textconv)|filter\..*\.(clean|smudge|process)"
            r"|merge\..*\.driver"
            r"|http\.(proxy|extraheader|cookiefile|sslverify|followredirects)"
            r"|http\..*\.(proxy|extraheader|cookiefile|sslverify|followredirects)"
            r"|protocol\..*\.allow)$"
        )
        result = self._runner(
            ["config", "--local", "--name-only", "--get-regexp", pattern], repo_root
        )
        if not result.available or result.error:
            return False, True
        if result.returncode == 1:
            return False, False
        if result.returncode == 0:
            return bool(result.stdout.strip()), False
        return False, True

    def ls_remote_oid(
        self, repo_root: str, remote: str, canonical_ref: str
    ) -> tuple[str | None, bool]:
        """Read the remote OID for a canonical ref via ``ls-remote``.

        Return (oid, unknown): a verified tip is (oid, False); a verified *absent*
        ref is (None, False); any failure/timeout/ambiguity is (None, True).
        """
        result = self._runner(
            [
                "-c", "credential.helper=", "-c", "http.proxy=",
                "-c", "http.followRedirects=false", "-c", "http.sslVerify=true",
                "ls-remote", "--exit-code", remote, canonical_ref,
            ],
            repo_root,
        )
        if not result.available or result.error:
            return None, True
        if result.returncode == 2:
            return None, False  # --exit-code: ref cleanly not found on the remote
        if result.returncode != 0:
            return None, True
        oid = _first_ls_remote_oid(result.stdout, canonical_ref)
        return (oid, False) if oid else (None, True)

    def is_ancestor(
        self, repo_root: str, ancestor_oid: str, descendant_oid: str
    ) -> tuple[bool, bool]:
        """Return (is_ancestor, unknown) using ``merge-base --is-ancestor``."""
        result = self._runner(
            ["merge-base", "--is-ancestor", ancestor_oid, descendant_oid], repo_root
        )
        if not result.available or result.error:
            return False, True
        if result.returncode == 0:
            return True, False
        if result.returncode == 1:
            return False, False
        return False, True

    def count_commits(self, repo_root: str, rev_range: str) -> tuple[int, bool]:
        """Return (commit_count, unknown) for a ``rev-list --count`` range."""
        result = self._runner(["rev-list", "--count", rev_range], repo_root)
        if not result.available or result.error or result.returncode != 0:
            return 0, True
        return _safe_int(result.stdout.strip()), False


def _safe_int(text: str) -> int:
    try:
        return int(text)
    except ValueError:
        return 0


def _parse_name_status(payload: str) -> tuple[int, int, int, tuple[str, ...]]:
    """Parse ``diff --name-status -z`` into (added, deleted, renamed, paths)."""
    tokens = [t for t in payload.split("\0") if t]
    added = deleted = renamed = 0
    paths: list[str] = []
    i = 0
    while i < len(tokens):
        status = tokens[i]
        code = status[0] if status else ""
        if code == "R":  # rename: status, source, destination
            renamed += 1
            if i + 2 < len(tokens):
                paths.extend((tokens[i + 1], tokens[i + 2]))
            i += 3
            continue
        if i + 1 < len(tokens):
            paths.append(tokens[i + 1])
        if code == "A":
            added += 1
        elif code == "D":
            deleted += 1
        i += 2
    return added, deleted, renamed, tuple(paths)


def _first_ls_remote_oid(stdout: str, canonical_ref: str) -> str | None:
    """Return the OID whose ref column exactly equals ``canonical_ref``."""
    for line in stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[1].strip() == canonical_ref:
            return parts[0].strip()
    return None


# Convenience type alias re-export for callers wiring a custom runner.
GitRunnerFactory = Callable[..., GitRunner]
