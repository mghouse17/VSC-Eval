"""Executor tests: verification, TOCTOU revalidation, consume-after-claim, hooks."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from voscus.guarded_git.authorization import AuthorizationAlreadyUsedError
from voscus.guarded_git.errors import PreflightStaleError
from voscus.guarded_git.models import (
    GitCommitRequest,
    GitPushRequest,
    GitPushUpdate,
    GitPublicOutcome,
)
from tests.subprocess_support import run_isolated
from tests.guarded_git_support import (
    ACTOR,
    GIT_AVAILABLE,
    git,
    make_connector,
    make_guarded_git,
    make_repo,
    new_conn,
    remote_oid,
    stage,
)

pytestmark = pytest.mark.skipif(not GIT_AVAILABLE, reason="git not available")


def _issue(connector, request, conn=None):
    """Mint an engine capability bound to REAL persisted action/decision rows.

    The placeholder ids this used to pass ("a"/"d") no longer work: the
    executor now writes real audit linkage, and audit_log.action_id has a
    foreign key to actions. Synthetic ids fail that constraint — which is the
    linkage doing its job, so the fixture supplies genuine rows rather than the
    executor being loosened back to action_id=None.
    """
    assessment = connector.assess(request, ACTOR)
    action, evaluation = connector.build_and_evaluate(assessment)
    if conn is None:
        return connector.issue_engine_capability(
            assessment, evaluation, action_id="a", decision_id="d"
        )
    from voscus.db.store import record_action, record_decision  # noqa: PLC0415

    with conn:
        action_id = record_action(conn, action)
        decision_id = record_decision(conn, action_id, evaluation.decision_result)
    return connector.issue_engine_capability(
        assessment, evaluation, action_id=action_id, decision_id=decision_id
    )


# --- successful execution + verification ------------------------------------

def test_commit_executes_and_advances_head(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn()
    before = git(work, "rev-parse", "HEAD").strip()
    stage(work, "a.txt")
    result = make_guarded_git(conn, work).commit(
        "add a", actor=ACTOR, operation_key="commit-advances-head",
    )
    assert result.public_outcome is GitPublicOutcome.SUCCEEDED
    assert git(work, "rev-parse", "HEAD").strip() != before
    # the new commit's parent is the previous HEAD (normal commit)
    assert git(work, "rev-parse", "HEAD~1").strip() == before


def test_commit_identity_is_server_owned_not_repository_config(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn()
    git(work, "config", "user.name", "Untrusted Repository User")
    git(work, "config", "user.email", "untrusted@example.test")
    stage(work, "identity.txt")
    config = make_connector(
        work,
        author_name="Trusted Voscus Executor",
        author_email="executor@voscus.test",
    )
    request = GitCommitRequest(message="server identity")
    cap = _issue(config, request, conn)
    assert config.execute(request, cap, ACTOR, conn).public_outcome is GitPublicOutcome.SUCCEEDED
    identity = git(work, "show", "-s", "--format=%an%n%ae%n%cn%n%ce", "HEAD").splitlines()
    assert identity == [
        "Trusted Voscus Executor", "executor@voscus.test",
        "Trusted Voscus Executor", "executor@voscus.test",
    ]


def test_amend_preserves_parent(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn()
    stage(work, "a.txt")
    make_guarded_git(conn, work).commit(
        "first", actor=ACTOR, operation_key="commit-before-amend",
    )
    original_parent = git(work, "rev-parse", "HEAD~1").strip()
    # amend the tip; the amended commit must keep the SAME parent
    connector = make_connector(work)
    request = GitCommitRequest(message="reworded", amend=True)
    cap = _issue(connector, request, conn)
    result = connector.execute(request, cap, ACTOR, conn)
    assert result.public_outcome is GitPublicOutcome.SUCCEEDED
    assert git(work, "rev-parse", "HEAD~1").strip() == original_parent


def test_push_executes_and_updates_remote(tmp_path: Path):
    work, bare = make_repo(tmp_path)
    conn = new_conn()
    git(work, "branch", "feature")
    result = make_guarded_git(conn, work).push(
        "origin", "feature", "feature", actor=ACTOR,
        operation_key="push-feature",
    )
    assert result.public_outcome is GitPublicOutcome.SUCCEEDED
    expected = git(work, "rev-parse", "feature").strip()
    assert result.head_after == expected
    assert remote_oid(bare, "refs/heads/feature") == expected


# --- TOCTOU revalidation + consume-after-claim (R3, R4) ---------------------

def test_staged_change_after_issue_is_stale_and_consumes(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn()
    connector = make_connector(work)
    stage(work, "a.txt")
    request = GitCommitRequest(message="add a")
    cap = _issue(connector, request, conn)
    stage(work, "b.txt")  # staged tree changes after the capability was minted
    with pytest.raises(PreflightStaleError):
        connector.execute(request, cap, ACTOR, conn)
    with pytest.raises(AuthorizationAlreadyUsedError):
        connector.execute(request, cap, ACTOR, conn)


def test_live_index_change_after_revalidation_cannot_enter_frozen_commit(
    tmp_path: Path, monkeypatch
):
    work, _bare = make_repo(tmp_path)
    conn = new_conn()
    connector = make_connector(work)
    stage(work, "approved.txt", "approved\n")
    request = GitCommitRequest(message="approved tree only")
    cap = _issue(connector, request, conn)
    executor = connector._executor  # pylint: disable=protected-access
    original = executor._run_frozen_commit  # pylint: disable=protected-access

    def race(req, fresh, repo_root):
        stage(work, "late.txt", "late\n")
        return original(req, fresh, repo_root)

    monkeypatch.setattr(executor, "_run_frozen_commit", race)
    result = connector.execute(request, cap, ACTOR, conn)
    assert result.public_outcome is GitPublicOutcome.SUCCEEDED
    committed = set(git(work, "show", "--pretty=", "--name-only", "HEAD").split())
    assert "approved.txt" in committed
    assert "late.txt" not in committed
    assert git(work, "diff", "--cached", "--name-only").strip() == "late.txt"


def test_live_ref_and_remote_change_cannot_redirect_frozen_push(
    tmp_path: Path, monkeypatch
):
    work, approved_remote = make_repo(tmp_path)
    attacker_remote = tmp_path / "attacker.git"
    run_isolated(["git", "init", "--bare", "-q", str(attacker_remote)])
    conn = new_conn()
    git(work, "branch", "feature")
    approved_oid = git(work, "rev-parse", "feature").strip()
    connector = make_connector(work)
    request = GitPushRequest(remote="origin", updates=(
        GitPushUpdate(source_ref="feature", destination_ref="feature"),
    ))
    cap = _issue(connector, request, conn)
    executor = connector._executor  # pylint: disable=protected-access
    original = executor._run_git  # pylint: disable=protected-access

    def race(req, fresh, repo_root):
        git(work, "checkout", "-q", "feature")
        git(work, "commit", "-q", "--allow-empty", "-m", "unapproved advance")
        git(work, "remote", "set-url", "origin", str(attacker_remote))
        return original(req, fresh, repo_root)

    monkeypatch.setattr(executor, "_run_git", race)
    result = connector.execute(request, cap, ACTOR, conn)
    assert result.public_outcome is GitPublicOutcome.SUCCEEDED
    assert remote_oid(approved_remote, "refs/heads/feature") == approved_oid
    assert remote_oid(attacker_remote, "refs/heads/feature") is None


def test_branch_ref_compare_and_swap_cannot_overwrite_concurrent_commit(
    tmp_path: Path, monkeypatch
):
    work, _bare = make_repo(tmp_path)
    conn = new_conn()
    connector = make_connector(work)
    stage(work, "approved.txt", "approved\n")
    request = GitCommitRequest(message="guarded commit")
    cap = _issue(connector, request, conn)
    executor = connector._executor  # pylint: disable=protected-access
    original = executor._run_process  # pylint: disable=protected-access
    raced = False

    def race(argv, repo_root, **kwargs):
        nonlocal raced
        if argv[0] == "update-ref" and not raced:
            raced = True
            git(work, "commit", "-q", "-m", "concurrent commit")
        return original(argv, repo_root, **kwargs)

    monkeypatch.setattr(executor, "_run_process", race)
    result = connector.execute(request, cap, ACTOR, conn)
    assert result.public_outcome is GitPublicOutcome.FAILED
    assert git(work, "log", "-1", "--pretty=%s").strip() == "concurrent commit"
    # consume-after-claim: the stale (claimed) capability is not reusable
    with pytest.raises(AuthorizationAlreadyUsedError):
        connector.execute(request, cap, ACTOR, conn)


def test_capability_is_single_use(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn()
    connector = make_connector(work)
    stage(work, "a.txt")
    request = GitCommitRequest(message="add a")
    cap = _issue(connector, request, conn)
    assert connector.execute(request, cap, ACTOR, conn).public_outcome is GitPublicOutcome.SUCCEEDED
    with pytest.raises(AuthorizationAlreadyUsedError):
        connector.execute(request, cap, ACTOR, conn)


def test_push_remote_moved_after_issue_is_stale(tmp_path: Path):
    work, bare = make_repo(tmp_path)
    conn = new_conn()
    git(work, "branch", "feature")
    git(work, "push", "-q", "origin", "feature")
    connector = make_connector(work)
    request = GitPushRequest(remote="origin", updates=(
        GitPushUpdate(source_ref="feature", destination_ref="feature"),))
    cap = _issue(connector, request, conn)
    # advance the remote feature after the capability was minted (remote TOCTOU)
    other = tmp_path / "other"
    run_isolated(["git", "clone", "-q", "-b", "feature", str(bare), str(other)])
    git(other, "config", "user.email", "o@o")
    git(other, "config", "user.name", "O")
    git(other, "commit", "-q", "--allow-empty", "-m", "advance")
    git(other, "push", "-q", "origin", "feature")
    with pytest.raises(PreflightStaleError):
        connector.execute(request, cap, ACTOR, conn)


# --- non-zero exit -> FAILED (consumed) -------------------------------------

def test_non_fast_forward_push_reports_failed(tmp_path: Path):
    work, bare = make_repo(tmp_path)
    conn = new_conn()
    git(work, "branch", "feature")
    git(work, "push", "-q", "origin", "feature")
    # advance remote so a plain (no-force) push is non-fast-forward at git level
    other = tmp_path / "other"
    run_isolated(["git", "clone", "-q", "-b", "feature", str(bare), str(other)])
    git(other, "config", "user.email", "o@o")
    git(other, "config", "user.name", "O")
    git(other, "commit", "-q", "--allow-empty", "-m", "advance")
    git(other, "push", "-q", "origin", "feature")
    git(work, "commit", "-q", "--allow-empty", "-m", "local advance")  # diverge
    connector = make_connector(work)
    request = GitPushRequest(remote="origin", updates=(
        GitPushUpdate(source_ref="feature", destination_ref="feature"),))
    # mint an engine capability directly (executor-level test) and run it; git
    # rejects the non-fast-forward push -> FAILED (and the capability is consumed).
    cap = _issue(connector, request, conn)
    result = connector.execute(request, cap, ACTOR, conn)
    assert result.public_outcome is GitPublicOutcome.FAILED
    with pytest.raises(AuthorizationAlreadyUsedError):
        connector.execute(request, cap, ACTOR, conn)


# --- hooks are not executed (D13) -------------------------------------------

def test_repository_hooks_are_disabled(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn()
    marker = work / "hook-ran.marker"
    hook = work / ".git" / "hooks" / "pre-commit"
    hook.write_text(f'#!/bin/sh\ntouch "{marker.as_posix()}"\nexit 1\n')
    hook.chmod(0o755)
    stage(work, "a.txt")
    # if the pre-commit hook ran it would create the marker and fail the commit
    result = make_guarded_git(conn, work).commit(
        "add a", actor=ACTOR, operation_key="commit-hooks-disabled",
    )
    assert result.public_outcome is GitPublicOutcome.SUCCEEDED
    assert not marker.exists()
