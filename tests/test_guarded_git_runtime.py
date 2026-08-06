"""Runtime integration: guarded git driven through the shipped AgentRuntime."""

from __future__ import annotations

from pathlib import Path

import pytest

from voscus.agent_runtime import AgentRuntime, ExecutionRejectedError
from voscus.db.audit_hash import verify_audit_chain
from voscus.domain_model.enums import ExecutionStatus
from voscus.guarded_git.models import GitCommitRequest, GitPushRequest, GitPushUpdate
from tests.guarded_git_support import (
    CONTEXT,
    GIT_AVAILABLE,
    event_types,
    git,
    make_connector,
    make_repo,
    make_runtime,
    new_conn,
    remote_oid,
    resolving_waiter,
    stage,
)
from voscus.retry_policy import retry_policy_from_config

pytestmark = pytest.mark.skipif(not GIT_AVAILABLE, reason="git not available")


def _main_push() -> GitPushRequest:
    return GitPushRequest(remote="origin", force=True, updates=(
        GitPushUpdate(source_ref="main", destination_ref="main"),))


def test_commit_allow_persists_decision_and_execution(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn(tmp_path)
    runtime, _db, executions = make_runtime(conn)
    stage(work, "a.txt")

    result = runtime.execute(
        make_connector(work), GitCommitRequest(message="add a"), CONTEXT,
        operation_key="commit-a",
    )

    assert result.decision == "ALLOW"
    assert result.execution_status is ExecutionStatus.SUCCEEDED
    assert result.connector == "guarded_git"
    # linkage: persisted execution references the decision + carries the capability id
    persisted = executions.get_execution(result.execution_id)
    assert persisted.status is ExecutionStatus.SUCCEEDED
    assert persisted.decision_id == result.decision_id
    assert persisted.metadata["capability_id"] == result.capability_id
    assert persisted.metadata["connector"] == "guarded_git"
    assert conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 1
    events = event_types(conn)
    for expected in ("action_recorded", "decision_recorded", "execution_recorded",
                     "guarded_git_execution_started", "guarded_git_executed"):
        assert expected in events, expected
    conn.commit()
    assert verify_audit_chain(conn).valid is True


def test_force_push_protected_rejected_never_executes(tmp_path: Path):
    work, bare = make_repo(tmp_path)
    conn = new_conn(tmp_path)
    _runtime, db, executions = make_runtime(conn)
    runtime = AgentRuntime(db, executions, waiter=resolving_waiter(conn, db, outcome="rejected"), retry_policy=retry_policy_from_config())
    before = remote_oid(bare, "refs/heads/main")

    with pytest.raises(ExecutionRejectedError):
        runtime.execute(make_connector(work), _main_push(), CONTEXT,
                        operation_key="rejected-push")

    assert remote_oid(bare, "refs/heads/main") == before  # remote main untouched
    events = event_types(conn)
    assert "escalation_created" in events and "escalation_resolved" in events
    assert "execution_recorded" not in events        # never created an execution
    assert "guarded_git_execution_started" not in events
    conn.commit()
    assert verify_audit_chain(conn).valid is True


def test_force_push_protected_approved_executes(tmp_path: Path):
    work, bare = make_repo(tmp_path)
    conn = new_conn(tmp_path)
    _runtime, db, executions = make_runtime(conn)
    runtime = AgentRuntime(db, executions, waiter=resolving_waiter(conn, db, outcome="approved"), retry_policy=retry_policy_from_config())
    git(work, "commit", "-q", "--allow-empty", "-m", "advance")  # fast-forward content

    result = runtime.execute(make_connector(work), _main_push(), CONTEXT,
                             operation_key="approved-push")

    assert result.decision == "ESCALATE"
    assert result.execution_status is ExecutionStatus.SUCCEEDED
    assert result.approval_id is not None
    assert remote_oid(bare, "refs/heads/main") == git(work, "rev-parse", "main").strip()
    persisted = executions.get_execution(result.execution_id)
    assert persisted.approval_id == result.approval_id
    conn.commit()
    assert verify_audit_chain(conn).valid is True
