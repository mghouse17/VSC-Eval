"""Standalone GuardedGit facade: decision handling, approval, and audit events."""

from __future__ import annotations

from pathlib import Path

import pytest

from voscus.approvals.authorization import (
    ApprovalNotAuthorizableError,
    ApprovalProvenanceError,
)
from voscus.db.audit_hash import verify_audit_chain
from voscus.db.service import DatabaseService
from voscus.engine.policy_engine import load_policy_yaml
from voscus.guarded_git import GuardedGit, GuardedGitConfig
from voscus.guarded_git.errors import (
    AuthorizationRequiredError,
    CorruptRepositoryError,
    OperationBlockedError,
)
from voscus.guarded_git.models import GitCommitRequest, GitPublicOutcome
from voscus.guarded_git.service import GitRuntimeConnector
from voscus.policy_provider import PolicyProvider
from tests.approval_flow_support import approved_run
from tests.guarded_git_support import (
    ACTOR,
    GIT_AVAILABLE,
    git,
    error_runner,
    event_types,
    make_config,
    make_repo,
    new_conn,
    remote_oid,
    runner_inspector,
    stage,
)

pytestmark = pytest.mark.skipif(not GIT_AVAILABLE, reason="git not available")

_BLOCK_COMMITS_YAML = """
schema_version: "0.2.0"
policy_version: "test-block"
name: "block-git-commits"
source: "test"
hard_blocks:
  - id: "block-git-commit"
    conditions:
      target_system: "git"
      payload.observed.operation: "commit"
    reason: "commits are blocked for this test"
"""


def test_facade_commit_allows_and_audits(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn()
    stage(work, "a.txt")
    result = GuardedGit(conn, config=make_config(work)).commit("add a", actor=ACTOR, operation_key="legacy-git-operation")
    assert result.public_outcome is GitPublicOutcome.SUCCEEDED
    events = event_types(conn)
    assert events.index("guarded_git_evaluated") < events.index("guarded_git_executed")
    conn.commit()
    assert verify_audit_chain(conn).valid is True


def test_facade_stage_requires_approval_and_stages_exact_bytes(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn(tmp_path)
    (work / "agent.txt").write_bytes(b"approved bytes\n")
    gg = GuardedGit(conn, config=make_config(work))
    result = approved_run(
        conn,
        lambda approval_id: gg.stage(
            ("agent.txt",), actor=ACTOR, operation_key="stage-agent-file",
            approval_id=approval_id,
        ),
        AuthorizationRequiredError,
    )
    assert result.public_outcome is GitPublicOutcome.SUCCEEDED
    assert git(work, "show", ":agent.txt") == "approved bytes\n"
    assert "guarded_git_authorization_required" in event_types(conn)


def test_facade_escalate_then_approve_executes(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn(tmp_path)
    gg = GuardedGit(conn, config=make_config(work))
    result = approved_run(
        conn,
        # protected branch → ESCALATE, then resumed with the persisted approval
        lambda aid: gg.push("origin", "main", "main", actor=ACTOR, operation_key="legacy-git-operation", approval_id=aid),
        AuthorizationRequiredError,
    )
    assert "guarded_git_authorization_required" in event_types(conn)
    assert result.public_outcome is GitPublicOutcome.SUCCEEDED
    conn.commit()
    assert verify_audit_chain(conn).valid is True


def test_git_self_authorization_probe_fails(tmp_path: Path):
    """An agent cannot approve its own escalated push, by any route.

    Before audit Gate 1 this was `gg.authorize(assessment, approver=ACTOR)`
    followed by the push, and the protected branch moved.
    """
    work, bare = make_repo(tmp_path)
    conn = new_conn(tmp_path)
    gg = GuardedGit(conn, config=make_config(work))
    before = remote_oid(bare, "refs/heads/main")
    assert not hasattr(gg, "authorize")

    with pytest.raises(AuthorizationRequiredError) as escalated:
        gg.push("origin", "main", "main", actor=ACTOR, operation_key="legacy-git-operation")
    approval_id = escalated.value.approval_id
    assert approval_id

    with pytest.raises(ApprovalNotAuthorizableError):
        gg.push("origin", "main", "main", actor=ACTOR, operation_key="legacy-git-operation", approval_id=approval_id)

    DatabaseService(conn).resolve_approval(
        approval_id=approval_id, outcome="approved",
        reason="approved by the agent itself", reviewed_by=ACTOR.actor_id,
    )
    with pytest.raises(ApprovalProvenanceError):
        gg.push("origin", "main", "main", actor=ACTOR, operation_key="legacy-git-operation", approval_id=approval_id)

    assert remote_oid(bare, "refs/heads/main") == before  # remote untouched
    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 0


def test_facade_preflight_rejection_audited(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn()
    from voscus.guarded_git.errors import NoStagedChangesError  # noqa: PLC0415

    with pytest.raises(NoStagedChangesError):
        GuardedGit(conn, config=make_config(work)).commit("nothing", actor=ACTOR, operation_key="legacy-git-operation")
    assert "guarded_git_preflight_rejected" in event_types(conn)


def test_facade_block_audited(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn()
    stage(work, "a.txt")
    provider = PolicyProvider(path="test", policy_set=load_policy_yaml(_BLOCK_COMMITS_YAML))
    gg = GuardedGit(conn, config=make_config(work), policy_provider=provider)
    with pytest.raises(OperationBlockedError):
        gg.commit("add a", actor=ACTOR, operation_key="legacy-git-operation")
    events = event_types(conn)
    assert events.index("guarded_git_evaluated") < events.index("guarded_git_blocked")


def test_corrupt_repository_fails_closed(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    connector = GitRuntimeConnector(
        make_config(work), inspector=runner_inspector(error_runner)
    )
    with pytest.raises(CorruptRepositoryError):
        connector.assess(GitCommitRequest(message="x"), ACTOR)


def test_from_config_fails_closed_without_workspace(monkeypatch):
    from voscus.config import Config  # noqa: PLC0415
    from voscus.guarded_git.errors import CapabilityUnavailableError  # noqa: PLC0415

    monkeypatch.setattr(Config, "VOSCUS_WORKSPACE_ROOT", None, raising=False)
    with pytest.raises(CapabilityUnavailableError):
        GuardedGitConfig.from_config(Config)
