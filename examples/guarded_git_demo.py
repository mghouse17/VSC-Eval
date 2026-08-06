#!/usr/bin/env python
"""End-to-end demo of the Voscus guarded git capability (Phase 3).

An in-process agent performs guarded ``git commit`` and ``git push`` operations
through the shipped ``AgentRuntime`` + ``GitRuntimeConnector``. Every operation is
evaluated and its decision persisted before any side effect; ALLOW/WARN execute
automatically; a force push to a protected branch escalates and waits for a human
approval (rejected -> never runs; approved -> executes). Force pushes and
protected branches are detected independently (never trusting the caller's flags).

Uses a temporary work repository and a local bare repository as ``origin`` (no
real network). Reuses only shipped infrastructure — decision engine, policy,
capability, execution lifecycle, approval workflow, and the shared audit chain.

Run:  python examples/guarded_git_demo.py
"""

from __future__ import annotations

import subprocess  # nosec B404 - fixed argv, no shell
import sys
import tempfile
from uuid import uuid4
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO_ROOT / "src"))

# pylint: disable=wrong-import-position
from voscus.agent_runtime import (  # noqa: E402
    AgentRuntime,
    ApprovalWaiter,
    ExecutionRejectedError,
    RuntimeContext,
)
from voscus.capabilities import ActorIdentity  # noqa: E402
from voscus.db.audit_hash import verify_audit_chain  # noqa: E402
from voscus.db.execution_service import ExecutionService  # noqa: E402
from voscus.db.service import DatabaseService  # noqa: E402
from voscus.db.store import connect_db, initialize_db  # noqa: E402
from voscus.guarded_git import GitRuntimeConnector, GuardedGitConfig  # noqa: E402
from voscus.guarded_git.models import (  # noqa: E402
    GitCommitRequest,
    GitPushRequest,
    GitPushUpdate,
)
from voscus.retry_policy import retry_policy_from_config
# pylint: enable=wrong-import-position

_GIT_POLICY = str(_REPO_ROOT / "policies" / "git.yaml")
AGENT = ActorIdentity(actor_type="agent", actor_id="demo-agent")
CONTEXT = RuntimeContext(actor=AGENT)


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(  # nosec B603 - fixed argv, no shell
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True,
        stdin=subprocess.DEVNULL,
    ).stdout


def _remote_oid(bare: Path, ref: str) -> str | None:
    out = subprocess.run(  # nosec B603
        ["git", "ls-remote", str(bare), ref], capture_output=True, text=True, check=True,
    ).stdout.strip()
    return out.split()[0] if out else None


def _operator_waiter(conn, db: DatabaseService, *, outcome: str) -> ApprovalWaiter:
    """A waiter whose poll 'sleep' is the operator resolving the pending approval.

    In production the operator runs ``voscus approvals approve|reject <id>``; here
    we resolve inline (the same ``resolve_approval`` call) for a single-process
    deterministic demo.
    """
    done = {"resolved": False}

    def operator_acts(_seconds: float) -> None:
        if done["resolved"]:
            return
        escalation_id = db.list_pending_approvals()[0]["escalation_id"]
        print(f"    [operator] resolving escalation {escalation_id} -> {outcome}")
        db.resolve_approval(approval_id=escalation_id, outcome=outcome,
                            reason=f"demo operator {outcome}", reviewed_by="operator-1",
                            # What the authenticated /approvals API records;
                            # authorization refuses self-asserted provenance.
                            identity_source="api_authenticated")
        done["resolved"] = True

    return ApprovalWaiter(conn, sleep=operator_acts)


def _print(label: str, result) -> None:
    print(f"  {label}: decision={result.decision} status={result.execution_status.value}")
    print(f"    action={result.action_id}  decision={result.decision_id}")
    print(f"    approval={result.approval_id}  execution={result.execution_id}")
    print(f"    capability={result.capability_id}")


def _make_repo(root: Path) -> tuple[Path, Path]:
    bare, work = root / "remote.git", root / "work"
    subprocess.run(["git", "init", "--bare", "-q", str(bare)], check=True)  # nosec B603
    subprocess.run(["git", "init", "-q", "-b", "main", str(work)], check=True)  # nosec B603
    _git(work, "config", "user.email", "agent@demo.test")
    _git(work, "config", "user.name", "Demo Agent")
    _git(work, "config", "commit.gpgsign", "false")
    (work / "README.md").write_text("# Demo\n")
    _git(work, "add", "README.md")
    _git(work, "commit", "-q", "-m", "initial commit")
    _git(work, "remote", "add", "origin", str(bare))
    _git(work, "push", "-q", "origin", "main")
    return work, bare


def _run(db, executions, connector, request, *, operator: str | None = None):
    waiter = _operator_waiter(executions.connection, db, outcome=operator) if operator else None
    runtime = AgentRuntime(db, executions, waiter=waiter, executor_id="git-demo", retry_policy=retry_policy_from_config())
    return runtime.execute(
        connector, request, CONTEXT, operation_key=f"git-demo-{uuid4()}"
    )


def main() -> int:  # pylint: disable=too-many-locals
    with tempfile.TemporaryDirectory() as tmp:
        work, bare = _make_repo(Path(tmp))
        conn = connect_db(str(Path(tmp) / "voscus.db"))
        initialize_db(conn)
        db, executions = DatabaseService(conn), ExecutionService(conn)
        config = GuardedGitConfig.for_workspace(str(work), policy_path=Path(_GIT_POLICY))

        def connector() -> GitRuntimeConnector:
            return GitRuntimeConnector(config)

        print("=" * 70)
        print("1. Normal edit + commit (auto-executes)")
        (work / "feature.py").write_text("print('hello')\n")
        _git(work, "add", "feature.py")
        _print("commit feature.py", _run(db, executions, connector(),
                                          GitCommitRequest(message="Add feature")))

        print("=" * 70)
        print("2. Push a feature branch (auto-executes)")
        _git(work, "branch", "feature")
        _print("push feature", _run(db, executions, connector(), GitPushRequest(
            remote="origin", set_upstream=True,
            updates=(GitPushUpdate(source_ref="feature", destination_ref="feature"),))))

        print("=" * 70)
        print("3. Force push to protected main - ESCALATES, operator REJECTS")
        main_before = _remote_oid(bare, "refs/heads/main")
        force_push = GitPushRequest(remote="origin", force=True, updates=(
            GitPushUpdate(source_ref="main", destination_ref="main"),))
        try:
            _run(db, executions, connector(), force_push, operator="rejected")
            print("  ERROR: the force push should not have executed")
        except ExecutionRejectedError as exc:
            print(f"  blocked: {exc.code} (approval {exc.approval_id})")
        print(f"    remote main unchanged: {main_before == _remote_oid(bare, 'refs/heads/main')}")

        print("=" * 70)
        print("4. Fast-forward push to main - ESCALATES (protected), operator APPROVES")
        _git(work, "commit", "-q", "--allow-empty", "-m", "advance main")
        _print("push main (approved)", _run(db, executions, connector(), GitPushRequest(
            remote="origin", updates=(GitPushUpdate(source_ref="main", destination_ref="main"),)),
            operator="approved"))
        print(f"    remote main advanced: "
              f"{_remote_oid(bare, 'refs/heads/main') == _git(work, 'rev-parse', 'main').strip()}")

        print("=" * 70)
        print("Audit trail")
        conn.commit()
        verification = verify_audit_chain(conn)
        counts: dict[str, int] = {}
        for (event_type,) in conn.execute("SELECT event_type FROM audit_log").fetchall():
            counts[event_type] = counts.get(event_type, 0) + 1
        for event_type in sorted(counts):
            print(f"    {event_type:<38} x{counts[event_type]}")
        print(f"  hash chain valid: {verification.valid} ({verification.checked_count} events)")
        decisions = conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
        rows = conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0]
        print(f"  persisted decisions: {decisions}   executions: {rows} "
              "(the rejected force push created a decision but no execution)")
        conn.close()
        return 0 if verification.valid else 1


if __name__ == "__main__":
    sys.exit(main())
