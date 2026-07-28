"""Unit tests for the fail-closed GitRepositoryInspector."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.guarded_git_support import (
    GIT_AVAILABLE,
    default_runner,
    error_runner,
    git,
    make_repo,
    not_a_repo_runner,
    remote_oid,
    runner_inspector,
    stage,
)

pytestmark = pytest.mark.skipif(not GIT_AVAILABLE, reason="git not available")


def _insp():
    return runner_inspector(default_runner())


def test_repository_root_and_branch(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    insp = _insp()
    detected, root, unknown = insp.repository_root(str(work))
    assert detected and not unknown and root is not None
    branch, detached, unk = insp.current_branch(str(work))
    assert branch == "main" and not detached and not unk


def test_not_a_repository_and_error_are_distinguished():
    insp_none = runner_inspector(not_a_repo_runner)
    detected, _root, unknown = insp_none.repository_root("/nowhere")
    assert detected is False and unknown is False  # cleanly not-a-repo
    insp_err = runner_inspector(error_runner)
    detected, _root, unknown = insp_err.repository_root("/nowhere")
    assert detected is False and unknown is True  # fail closed


def test_detached_head(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    head = git(work, "rev-parse", "HEAD").strip()
    git(work, "checkout", "-q", head)  # detach
    _branch, detached, unknown = _insp().current_branch(str(work))
    assert detached is True and unknown is False


def test_write_tree_and_staged_summary(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    insp = _insp()
    stage(work, "a.txt")
    stage(work, "b.bin", "\x00\x01\x02")
    tree, unknown = insp.write_tree(str(work))
    assert tree and not unknown
    summary = insp.staged_summary(str(work))
    assert summary.files_changed == 2 and summary.added == 2
    assert summary.binary_files == 1 and set(summary.paths) == {"a.txt", "b.bin"}


def test_head_tree_and_parents(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    insp = _insp()
    head, _ = insp.resolve_commit(str(work), "HEAD")
    tree, unknown = insp.head_tree(str(work))
    assert tree and not unknown
    parents, punknown = insp.commit_parents(str(work), head)
    assert parents == () and not punknown  # initial commit has no parents


def test_ls_remote_present_absent_and_ancestry(tmp_path: Path):
    work, bare = make_repo(tmp_path)
    insp = _insp()
    oid, unknown = insp.ls_remote_oid(str(work), "origin", "refs/heads/main")
    assert oid == remote_oid(bare, "refs/heads/main") and not unknown
    missing, munknown = insp.ls_remote_oid(str(work), "origin", "refs/heads/nope")
    assert missing is None and munknown is False  # verified absent
    head, _ = insp.resolve_commit(str(work), "HEAD")
    is_anc, anc_unknown = insp.is_ancestor(str(work), oid, head)
    assert is_anc is True and anc_unknown is False


def test_ls_remote_unknown_fails_closed():
    insp = runner_inspector(error_runner)
    oid, unknown = insp.ls_remote_oid("/x", "origin", "refs/heads/main")
    assert oid is None and unknown is True


def test_every_read_fails_closed_on_error():
    """Under an erroring git runner, every inspector read reports unknown."""
    insp = runner_inspector(error_runner)
    assert insp.current_branch("/x") == (None, False, True)
    assert insp.resolve_commit("/x", "HEAD") == (None, True)
    assert insp.head_tree("/x") == (None, True)
    assert insp.write_tree("/x") == (None, True)
    assert insp.commit_parents("/x", "deadbeef") == ((), True)
    assert insp.staged_summary("/x").unknown is True
    assert insp.remote_url("/x", "origin") == (None, True)
    assert insp.is_ancestor("/x", "a", "b") == (False, True)
    assert insp.count_commits("/x", "a..b") == (0, True)


def test_ls_remote_verified_absent_via_exit_code(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    # a branch that does not exist on the remote is a verified absence (rc 2)
    oid, unknown = _insp().ls_remote_oid(str(work), "origin", "refs/heads/absent")
    assert oid is None and unknown is False
