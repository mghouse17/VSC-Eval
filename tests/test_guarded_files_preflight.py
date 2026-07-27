"""Structural preflight rejection and fingerprint tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from voscus.guarded_files import preflight
from voscus.guarded_files.errors import (
    CredentialReadBlockedError,
    InvalidRequestError,
    OverwriteNotAuthorizedError,
    PathNotFoundError,
    RecursiveOperationNotAuthorizedError,
    SensitivePathError,
    WorkspaceRootProtectedError,
)
from voscus.guarded_files.git_inspector import GitInspector
from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation
from tests.guarded_files_support import AGENT, ScriptedGitRunner, make_config, not_a_repo_runner


def _assess(op, tmp_path, **kw):
    cfg = make_config(tmp_path)
    req = FilesystemActionRequest(operation=op, **kw)
    return preflight.assess(req, AGENT, cfg, git_inspector=GitInspector(not_a_repo_runner))


def test_missing_source_read_rejected(tmp_path: Path):
    with pytest.raises(PathNotFoundError):
        _assess(FilesystemOperation.READ, tmp_path, path="nope.txt")


def test_credential_read_blocked(tmp_path: Path):
    (tmp_path / ".env").write_text("SECRET=1")
    with pytest.raises(CredentialReadBlockedError):
        _assess(FilesystemOperation.READ, tmp_path, path=".env")


def test_write_overwrite_without_flag_rejected(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    with pytest.raises(OverwriteNotAuthorizedError):
        _assess(FilesystemOperation.WRITE, tmp_path, path="a.txt", content="y")


def test_delete_nonempty_dir_without_recursive_rejected(tmp_path: Path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "f").write_text("x")
    with pytest.raises(RecursiveOperationNotAuthorizedError):
        _assess(FilesystemOperation.DELETE, tmp_path, path="d")


def test_delete_workspace_root_rejected(tmp_path: Path):
    with pytest.raises(WorkspaceRootProtectedError):
        _assess(FilesystemOperation.DELETE, tmp_path, path=".", recursive=True)


def test_git_dir_mutation_rejected(tmp_path: Path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("x")
    with pytest.raises(SensitivePathError):
        _assess(
            FilesystemOperation.WRITE, tmp_path, path=".git/config",
            content="y", overwrite=True,
        )


def test_voscus_dir_access_rejected(tmp_path: Path):
    (tmp_path / ".voscus").mkdir()
    (tmp_path / ".voscus" / "secret").write_text("x")
    with pytest.raises(SensitivePathError):
        _assess(FilesystemOperation.READ, tmp_path, path=".voscus/secret")


def test_move_into_own_descendant_rejected(tmp_path: Path):
    (tmp_path / "d").mkdir()
    with pytest.raises(InvalidRequestError):
        _assess(
            FilesystemOperation.MOVE, tmp_path, path="d", destination="d/inner"
        )


def test_same_source_and_destination_rejected(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    with pytest.raises(InvalidRequestError):
        _assess(
            FilesystemOperation.RENAME, tmp_path, path="a.txt", destination="a.txt"
        )


def test_fingerprints_present_and_stable(tmp_path: Path):
    (tmp_path / "a.txt").write_text("hello")
    a1 = _assess(FilesystemOperation.READ, tmp_path, path="a.txt")
    a2 = _assess(FilesystemOperation.READ, tmp_path, path="a.txt")
    assert a1.request_fingerprint == a2.request_fingerprint
    assert a1.assessment_fingerprint == a2.assessment_fingerprint


def test_assessment_fingerprint_changes_with_content(tmp_path: Path):
    (tmp_path / "a.txt").write_text("hello")
    before = _assess(FilesystemOperation.READ, tmp_path, path="a.txt")
    (tmp_path / "a.txt").write_text("changed content")
    after = _assess(FilesystemOperation.READ, tmp_path, path="a.txt")
    assert before.assessment_fingerprint != after.assessment_fingerprint


def test_git_unknown_mutation_is_data_mutate(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    cfg = make_config(tmp_path)
    req = FilesystemActionRequest(
        operation=FilesystemOperation.WRITE, path="a.txt", content="y", overwrite=True
    )
    from tests.guarded_files_support import git_error_runner  # noqa: PLC0415

    assessment = preflight.assess(
        req, AGENT, cfg, git_inspector=GitInspector(git_error_runner)
    )
    assert assessment.source_git.status_unknown is True
    assert assessment.action_type == "data_mutate"


def test_tracked_file_write_is_data_mutate(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    cfg = make_config(tmp_path)
    runner = ScriptedGitRunner(toplevel=str(tmp_path), tracked=True)
    req = FilesystemActionRequest(
        operation=FilesystemOperation.WRITE, path="a.txt", content="y", overwrite=True
    )
    assessment = preflight.assess(req, AGENT, cfg, git_inspector=GitInspector(runner))
    assert assessment.action_type == "data_mutate"
    assert assessment.git_sensitive_mutation is True
