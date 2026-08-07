"""Shared helpers for guarded git tests.

Builds a real temporary git repository plus a **local bare remote** (guarded by
git availability), an injected ``GitRunner`` for deterministic unit tests, and a
shared ``DatabaseService``/``ExecutionService``/``AgentRuntime`` for the runtime
path. No real network is used — the "remote" is a local bare repo.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from voscus.agent_runtime import AgentRuntime, ApprovalWaiter, RuntimeContext
from voscus.capabilities import ActorIdentity
from voscus.db.execution_service import ExecutionService
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db, initialize_db
from voscus.guarded_files.git_inspector import GitCommandResult
from voscus.guarded_git import GitRuntimeConnector, GuardedGit, GuardedGitConfig
from voscus.guarded_git.repository import GitRepositoryInspector, make_git_runner
from voscus.guarded_git.service import _build_inspector
from tests.subprocess_support import run_isolated
from voscus.retry_policy import retry_policy_from_config

ACTOR = ActorIdentity(actor_type="agent", actor_id="agent-1")
APPROVER = ActorIdentity(actor_type="human", actor_id="approver-1")
CONTEXT = RuntimeContext(actor=ACTOR)

GIT_AVAILABLE = shutil.which("git") is not None


def git(cwd: Path, *args: str) -> str:
    """Run a git command in ``cwd`` and return stdout (raises on failure)."""
    return run_isolated(["git", *args], cwd=cwd).stdout


def make_repo(tmp_path: Path) -> tuple[Path, Path]:
    """Create (work, bare) — a work repo on ``main`` with an initial commit pushed."""
    bare = tmp_path / "remote.git"
    work = tmp_path / "work"
    run_isolated(["git", "init", "--bare", "-q", str(bare)])
    run_isolated(["git", "init", "-q", "-b", "main", str(work)])
    git(work, "config", "user.email", "t@t.test")
    git(work, "config", "user.name", "Test")
    git(work, "config", "commit.gpgsign", "false")
    (work / "README.md").write_text("hello\n")
    git(work, "add", "README.md")
    git(work, "commit", "-q", "-m", "init")
    git(work, "remote", "add", "origin", str(bare))
    git(work, "push", "-q", "origin", "main")
    return work, bare


def stage(work: Path, name: str, content: str = "x\n") -> None:
    """Write and stage a file in the work repo."""
    (work / name).write_text(content)
    git(work, "add", name)


def make_config(work: Path, **overrides) -> GuardedGitConfig:
    """Build a GuardedGitConfig for a work repo (default git.yaml policy)."""
    return GuardedGitConfig.for_workspace(str(work), **overrides)


def make_connector(work: Path, *, config=None, **overrides) -> GitRuntimeConnector:
    """A GitRuntimeConnector over a real work repo."""
    return GitRuntimeConnector(config or make_config(work, **overrides))


def make_guarded_git(conn, work: Path, *, config=None, **overrides) -> GuardedGit:
    """A standalone GuardedGit facade over a real work repo."""
    return GuardedGit(conn, config=config or make_config(work, **overrides))


def real_inspector(config: GuardedGitConfig) -> GitRepositoryInspector:
    return _build_inspector(config)


def runner_inspector(runner) -> GitRepositoryInspector:
    """An inspector over an injected runner (deterministic unit tests)."""
    return GitRepositoryInspector(runner)


def not_a_repo_runner(_args, _cwd) -> GitCommandResult:
    """rev-parse reports 'not a git repository' (128); other calls succeed empty."""
    if _args[:2] == ["rev-parse", "--show-toplevel"]:
        return GitCommandResult(available=True, returncode=128, stdout="")
    return GitCommandResult(available=True, returncode=0, stdout="")


def error_runner(_args, _cwd) -> GitCommandResult:
    """Every git call errors unexpectedly (unknown => fail closed)."""
    return GitCommandResult(available=True, returncode=-1, stdout="", error=True)


def default_runner(git_executable: str = "git"):
    return make_git_runner(git_executable, timeout_seconds=15, output_limit=1 << 20)


def new_conn(tmp_path: Path | None = None):
    target = str(tmp_path / "voscus.db") if tmp_path is not None else ":memory:"
    conn = connect_db(target)
    initialize_db(conn)
    return conn


def make_runtime(conn, *, waiter: ApprovalWaiter | None = None):
    db = DatabaseService(conn)
    executions = ExecutionService(conn)
    return AgentRuntime(db, executions, waiter=waiter, retry_policy=retry_policy_from_config()), db, executions


def resolving_waiter(conn, db, *, outcome: str) -> ApprovalWaiter:
    """Waiter whose sleep resolves the single pending approval once (operator)."""
    state = {"resolved": False}

    def sleep(_seconds: float) -> None:
        if state["resolved"]:
            return
        pending = db.list_pending_approvals()
        assert pending, "no pending approval to resolve"
        db.resolve_approval(
            approval_id=pending[0]["escalation_id"], outcome=outcome,
            reason="operator decision", reviewed_by="approver-1",
            # Mirrors the authenticated operator API. Authorization refuses
            # cli_self_asserted / api_self_asserted, so a fixture that used the
            # default would be approving through a path no execution may use.
            identity_source="api_authenticated",
        )
        state["resolved"] = True

    return ApprovalWaiter(conn, sleep=sleep)


def remote_oid(bare: Path, canonical_ref: str) -> str | None:
    out = run_isolated(["git", "ls-remote", str(bare), canonical_ref]).stdout.strip()
    return out.split()[0] if out else None


def event_types(conn) -> list[str]:
    return [r[0] for r in conn.execute("SELECT event_type FROM audit_log ORDER BY rowid").fetchall()]
