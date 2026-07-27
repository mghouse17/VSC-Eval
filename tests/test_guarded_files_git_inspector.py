"""Fail-closed Git inspection tests (injected runner)."""

from __future__ import annotations

from voscus.guarded_files.git_inspector import GitInspector
from tests.guarded_files_support import (
    ScriptedGitRunner,
    git_error_runner,
    git_missing_runner,
    not_a_repo_runner,
)


def test_not_a_repository():
    status = GitInspector(not_a_repo_runner).inspect("/ws/a.txt", is_dir=False)
    assert status.repository_detected is False
    assert status.status_unknown is False
    assert status.tracked is False


def test_git_missing_is_unknown():
    status = GitInspector(git_missing_runner).inspect("/ws/a.txt", is_dir=False)
    assert status.status_unknown is True
    assert status.tracked is False


def test_git_error_is_unknown():
    status = GitInspector(git_error_runner).inspect("/ws/a.txt", is_dir=False)
    assert status.status_unknown is True


def test_tracked_clean_file():
    runner = ScriptedGitRunner(toplevel="/ws", tracked=True)
    status = GitInspector(runner).inspect("/ws/a.txt", is_dir=False)
    assert status.repository_detected is True
    assert status.tracked is True
    assert status.modified is False
    assert status.staged is False
    assert status.status_unknown is False


def test_tracked_modified_file():
    runner = ScriptedGitRunner(toplevel="/ws", tracked=True, modified=True)
    status = GitInspector(runner).inspect("/ws/a.txt", is_dir=False)
    assert status.tracked is True
    assert status.modified is True


def test_tracked_staged_file():
    runner = ScriptedGitRunner(toplevel="/ws", tracked=True, staged=True)
    status = GitInspector(runner).inspect("/ws/a.txt", is_dir=False)
    assert status.staged is True


def test_ignored_file():
    runner = ScriptedGitRunner(toplevel="/ws", ignored=True)
    status = GitInspector(runner).inspect("/ws/a.log", is_dir=False)
    assert status.ignored is True
    assert status.tracked is False


def test_untracked_file():
    runner = ScriptedGitRunner(toplevel="/ws", tracked=False)
    status = GitInspector(runner).inspect("/ws/new.txt", is_dir=False)
    assert status.tracked is False
    assert status.status_unknown is False


def test_directory_tracked_descendants():
    runner = ScriptedGitRunner(toplevel="/ws", tracked=True, descendant_count=5)
    status = GitInspector(runner).inspect("/ws/src", is_dir=True)
    assert status.tracked_descendant_count == 5
