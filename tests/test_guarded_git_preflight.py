"""Structural preflight rejections + the guarded-git decision matrix (R1-R4)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from voscus.guarded_git.errors import (
    DetachedHeadError,
    InvalidGitArgumentError,
    NoStagedChangesError,
    NotARepositoryError,
    PreflightStaleError,
    RemoteNotConfiguredError,
    RepositoryEscapeError,
    UnsupportedGitOperationError,
)
from voscus.guarded_git.models import (
    GitCommitRequest,
    GitOperation,
    GitPushRequest,
    GitPushUpdate,
)
from tests.subprocess_support import run_isolated
from tests.guarded_git_support import (
    ACTOR,
    GIT_AVAILABLE,
    git,
    make_config,
    make_connector,
    make_repo,
    not_a_repo_runner,
    remote_oid,
    runner_inspector,
    stage,
)
from voscus.guarded_git import GitRuntimeConnector

pytestmark = pytest.mark.skipif(not GIT_AVAILABLE, reason="git not available")


def _decide(connector: GitRuntimeConnector, request) -> str:
    assessment = connector.assess(request, ACTOR)
    _action, evaluation = connector.build_and_evaluate(assessment)
    return evaluation.decision_result.decision.value


def _push(dst="main", src="main", **kw) -> GitPushRequest:
    return GitPushRequest(remote="origin", updates=(GitPushUpdate(source_ref=src, destination_ref=dst),), **kw)


# --- structural rejections --------------------------------------------------

def test_guarded_git_operation_contract_is_closed_to_stage_commit_and_push():
    assert {operation.value for operation in GitOperation} == {"stage", "commit", "push"}


def test_not_a_repository(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    connector = GitRuntimeConnector(
        make_config(work), inspector=runner_inspector(not_a_repo_runner)
    )
    with pytest.raises(NotARepositoryError):
        connector.assess(GitCommitRequest(message="x"), ACTOR)


def test_detached_head_rejected(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    git(work, "checkout", "-q", git(work, "rev-parse", "HEAD").strip())
    with pytest.raises(DetachedHeadError):
        make_connector(work).assess(GitCommitRequest(message="x"), ACTOR)


def test_empty_commit_rejected(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    with pytest.raises(NoStagedChangesError):
        make_connector(work).assess(GitCommitRequest(message="nothing staged"), ACTOR)


def test_allow_empty_unsupported(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    stage(work, "a.txt")
    with pytest.raises(UnsupportedGitOperationError):
        make_connector(work).assess(GitCommitRequest(message="x", allow_empty=True), ACTOR)


def test_push_delete_unsupported(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    req = GitPushRequest(remote="origin", updates=(GitPushUpdate(source_ref=None, destination_ref="main"),))
    with pytest.raises(UnsupportedGitOperationError):
        make_connector(work).assess(req, ACTOR)


def test_push_multiple_refs_unsupported(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    req = GitPushRequest(remote="origin", updates=(
        GitPushUpdate(source_ref="main", destination_ref="main"),
        GitPushUpdate(source_ref="main", destination_ref="dev"),
    ))
    with pytest.raises(UnsupportedGitOperationError):
        make_connector(work).assess(req, ACTOR)


def test_push_tag_unsupported(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    req = GitPushRequest(remote="origin", updates=(
        GitPushUpdate(source_ref="main", destination_ref="refs/tags/v1"),))
    with pytest.raises(UnsupportedGitOperationError):
        make_connector(work).assess(req, ACTOR)


def test_push_raw_url_remote_unsupported(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    req = GitPushRequest(remote="https://evil.example/x.git",
                         updates=(GitPushUpdate(source_ref="main", destination_ref="main"),))
    with pytest.raises(UnsupportedGitOperationError):
        make_connector(work).assess(req, ACTOR)


def test_push_remote_not_configured(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    req = GitPushRequest(remote="upstream",
                         updates=(GitPushUpdate(source_ref="main", destination_ref="main"),))
    with pytest.raises(RemoteNotConfiguredError):
        make_connector(work).assess(req, ACTOR)


def test_push_invalid_ref(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    with pytest.raises(InvalidGitArgumentError):
        make_connector(work).assess(_push(dst="bad..ref"), ACTOR)


def test_repository_escape(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    sub = work / "sub"
    sub.mkdir()
    config = make_config(sub)  # workspace is a subdir; repo root is above it
    with pytest.raises(RepositoryEscapeError):
        GitRuntimeConnector(config).assess(GitCommitRequest(message="x"), ACTOR)


# --- decision matrix --------------------------------------------------------

def test_small_commit_allows(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    stage(work, "a.txt")
    assert _decide(make_connector(work), GitCommitRequest(message="add a")) == "ALLOW"


def test_large_commit_warns(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    stage(work, "a.txt")
    stage(work, "b.txt")
    connector = make_connector(work, large_commit_files=1)
    assert _decide(connector, GitCommitRequest(message="big")) == "WARN"


def test_sensitive_commit_escalates(tmp_path: Path):
    # The trusted content observer strengthens sensitive-path commits from WARN to
    # ESCALATE (a `.env` file is a sensitive path; sensitive_path_touched → ESCALATE).
    work, _bare = make_repo(tmp_path)
    stage(work, ".env", "SETTING=1\n")  # no credential value — sensitive PATH, not secret
    assert _decide(make_connector(work), GitCommitRequest(message="settings")) == "ESCALATE"


def test_binary_commit_warns(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    stage(work, "blob.bin", "\x00\x01\x02\x00")
    assert _decide(make_connector(work), GitCommitRequest(message="bin")) == "WARN"


def test_amend_escalates(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    assert _decide(make_connector(work), GitCommitRequest(message="reword", amend=True)) == "ESCALATE"


def test_new_branch_push_warns(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    git(work, "branch", "feature")
    assert _decide(make_connector(work), _push(dst="feature", src="feature")) == "WARN"


def test_protected_branch_push_escalates(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    assert _decide(make_connector(work), _push()) == "ESCALATE"


def test_force_push_escalates(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    git(work, "branch", "feature")
    git(work, "push", "-q", "origin", "feature")
    # force to a non-protected branch still escalates on force intent alone
    assert _decide(make_connector(work), _push(dst="feature", src="feature", force=True)) == "ESCALATE"


def test_non_fast_forward_push_escalates(tmp_path: Path):
    work, bare = make_repo(tmp_path)
    git(work, "branch", "feature")
    git(work, "push", "-q", "origin", "feature")
    _advance_remote_ref(tmp_path, bare, "feature")
    # local feature is now behind the remote → non-fast-forward
    assert _decide(make_connector(work), _push(dst="feature", src="feature")) == "ESCALATE"


def _advance_remote_ref(tmp_path: Path, bare: Path, branch: str) -> None:
    other = tmp_path / f"other-{branch}"
    run_isolated(["git", "clone", "-q", "-b", branch, str(bare), str(other)])
    git(other, "config", "user.email", "o@o.test")
    git(other, "config", "user.name", "Other")
    git(other, "commit", "-q", "--allow-empty", "-m", "remote advance")
    git(other, "push", "-q", "origin", branch)


def test_force_with_lease_matching_escalates_on_force(tmp_path: Path):
    work, bare = make_repo(tmp_path)
    git(work, "branch", "feature")
    git(work, "push", "-q", "origin", "feature")
    tip = remote_oid(bare, "refs/heads/feature")
    req = GitPushRequest(remote="origin", force_with_lease=True, updates=(
        GitPushUpdate(source_ref="feature", destination_ref="feature", caller_expected_remote_oid=tip),))
    # matching lease proceeds through assessment; force intent → ESCALATE
    assert _decide(make_connector(work), req) == "ESCALATE"


def test_force_with_lease_mismatch_rejected(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    git(work, "branch", "feature")
    git(work, "push", "-q", "origin", "feature")
    req = GitPushRequest(remote="origin", force_with_lease=True, updates=(
        GitPushUpdate(source_ref="feature", destination_ref="feature",
                      caller_expected_remote_oid="0" * 40),))
    with pytest.raises(PreflightStaleError):
        make_connector(work).assess(req, ACTOR)


def test_force_with_lease_unknown_escalates(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    git(work, "branch", "feature")
    git(work, "push", "-q", "origin", "feature")
    # force-with-lease with no caller expectation → lease_unknown → ESCALATE
    req = GitPushRequest(remote="origin", force_with_lease=True, updates=(
        GitPushUpdate(source_ref="feature", destination_ref="feature"),))
    assert _decide(make_connector(work), req) == "ESCALATE"


def test_remote_unverified_escalates(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    git(work, "branch", "feature")
    git(work, "push", "-q", "origin", "feature")
    # Repoint origin at a nonexistent path so ls-remote fails -> remote_unverified
    # -> ESCALATE (fail closed), without deleting read-only git objects.
    git(work, "remote", "set-url", "origin", str(tmp_path / "gone.git"))
    assert _decide(make_connector(work), _push(dst="feature", src="feature")) == "ESCALATE"
