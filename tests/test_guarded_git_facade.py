"""Standalone GuardedGit facade: decision handling, approval, and audit events."""

from __future__ import annotations

from pathlib import Path

import pytest

from voscus.db.audit_hash import verify_audit_chain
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
from tests.guarded_git_support import (
    ACTOR,
    APPROVER,
    GIT_AVAILABLE,
    error_runner,
    event_types,
    make_config,
    make_repo,
    new_conn,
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
    result = GuardedGit(conn, config=make_config(work)).commit("add a", actor=ACTOR)
    assert result.public_outcome is GitPublicOutcome.SUCCEEDED
    events = event_types(conn)
    assert events.index("guarded_git_evaluated") < events.index("guarded_git_executed")
    conn.commit()
    assert verify_audit_chain(conn).valid is True


def test_facade_escalate_then_authorize_executes(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn()
    gg = GuardedGit(conn, config=make_config(work))
    try:
        gg.push("origin", "main", "main", actor=ACTOR)  # protected → ESCALATE
        pytest.fail("expected AuthorizationRequiredError")
    except AuthorizationRequiredError as exc:
        assert "guarded_git_authorization_required" in event_types(conn)
        capability = gg.authorize(exc.assessment, approver=APPROVER)
        result = gg.push("origin", "main", "main", actor=ACTOR, capability=capability)
    assert result.public_outcome is GitPublicOutcome.SUCCEEDED
    conn.commit()
    assert verify_audit_chain(conn).valid is True


def test_facade_preflight_rejection_audited(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn()
    from voscus.guarded_git.errors import NoStagedChangesError  # noqa: PLC0415

    with pytest.raises(NoStagedChangesError):
        GuardedGit(conn, config=make_config(work)).commit("nothing", actor=ACTOR)
    assert "guarded_git_preflight_rejected" in event_types(conn)


def test_facade_block_audited(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn()
    stage(work, "a.txt")
    provider = PolicyProvider(path="test", policy_set=load_policy_yaml(_BLOCK_COMMITS_YAML))
    gg = GuardedGit(conn, config=make_config(work), policy_provider=provider)
    with pytest.raises(OperationBlockedError):
        gg.commit("add a", actor=ACTOR)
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
