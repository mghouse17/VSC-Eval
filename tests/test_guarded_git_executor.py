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


def _issue(connector, request):
    assessment = connector.assess(request, ACTOR)
    _action, evaluation = connector.build_and_evaluate(assessment)
    cap = connector.issue_engine_capability(
        assessment, evaluation, action_id="a", decision_id="d"
    )
    return cap


# --- successful execution + verification ------------------------------------

def test_commit_executes_and_advances_head(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn()
    before = git(work, "rev-parse", "HEAD").strip()
    stage(work, "a.txt")
    result = make_guarded_git(conn, work).commit("add a", actor=ACTOR)
    assert result.public_outcome is GitPublicOutcome.SUCCEEDED
    assert git(work, "rev-parse", "HEAD").strip() != before
    # the new commit's parent is the previous HEAD (normal commit)
    assert git(work, "rev-parse", "HEAD~1").strip() == before


def test_amend_preserves_parent(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn()
    stage(work, "a.txt")
    make_guarded_git(conn, work).commit("first", actor=ACTOR)
    original_parent = git(work, "rev-parse", "HEAD~1").strip()
    # amend the tip; the amended commit must keep the SAME parent
    connector = make_connector(work)
    request = GitCommitRequest(message="reworded", amend=True)
    cap = _issue(connector, request)
    result = connector.execute(request, cap, ACTOR, conn)
    assert result.public_outcome is GitPublicOutcome.SUCCEEDED
    assert git(work, "rev-parse", "HEAD~1").strip() == original_parent


def test_push_executes_and_updates_remote(tmp_path: Path):
    work, bare = make_repo(tmp_path)
    conn = new_conn()
    git(work, "branch", "feature")
    result = make_guarded_git(conn, work).push("origin", "feature", "feature", actor=ACTOR)
    assert result.public_outcome is GitPublicOutcome.SUCCEEDED
    assert remote_oid(bare, "refs/heads/feature") == git(work, "rev-parse", "feature").strip()


# --- TOCTOU revalidation + consume-after-claim (R3, R4) ---------------------

def test_staged_change_after_issue_is_stale_and_consumes(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn()
    connector = make_connector(work)
    stage(work, "a.txt")
    request = GitCommitRequest(message="add a")
    cap = _issue(connector, request)
    stage(work, "b.txt")  # staged tree changes after the capability was minted
    with pytest.raises(PreflightStaleError):
        connector.execute(request, cap, ACTOR, conn)
    # consume-after-claim: the stale (claimed) capability is not reusable
    with pytest.raises(AuthorizationAlreadyUsedError):
        connector.execute(request, cap, ACTOR, conn)


def test_capability_is_single_use(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    conn = new_conn()
    connector = make_connector(work)
    stage(work, "a.txt")
    request = GitCommitRequest(message="add a")
    cap = _issue(connector, request)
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
    cap = _issue(connector, request)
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
    cap = _issue(connector, request)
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
    result = make_guarded_git(conn, work).commit("add a", actor=ACTOR)
    assert result.public_outcome is GitPublicOutcome.SUCCEEDED
    assert not marker.exists()
