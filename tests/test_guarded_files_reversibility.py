"""Reversibility classification tests."""

from __future__ import annotations

from pathlib import Path

from voscus.guarded_files.impact import assess_impact
from voscus.guarded_files.models import (
    FilesystemActionRequest,
    FilesystemOperation,
    GitPathStatus,
    ImpactAssessment,
    ReversibilityClass,
)
from voscus.guarded_files.path_guard import assess_path
from voscus.guarded_files.reversibility import assess_reversibility
from tests.guarded_files_support import make_config


def _rev(op, path, tmp_path, *, git=None, impact=None, **kw):
    cfg = make_config(tmp_path)
    src = assess_path(path, cfg)
    dest = assess_path(kw["destination"], cfg) if kw.get("destination") else None
    req = FilesystemActionRequest(operation=op, path=path, **kw)
    imp = impact or assess_impact(req, src, dest, cfg)
    return assess_reversibility(
        req, src, dest, git or GitPathStatus(repository_detected=False), imp, cfg
    )


def test_new_file_fully_reversible(tmp_path: Path):
    r = _rev(FilesystemOperation.WRITE, "new.txt", tmp_path, content="x")
    assert r.classification is ReversibilityClass.FULLY_REVERSIBLE
    assert r.backup_required is False


def test_overwrite_requires_backup(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    r = _rev(
        FilesystemOperation.WRITE, "a.txt", tmp_path, content="y", overwrite=True
    )
    assert r.classification is ReversibilityClass.REVERSIBLE_WITH_BACKUP
    assert r.backup_required is True
    assert r.backup_available is True


def test_delete_tracked_modified_requires_backup(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    git = GitPathStatus(repository_detected=True, tracked=True, modified=True)
    r = _rev(FilesystemOperation.DELETE, "a.txt", tmp_path, git=git)
    assert r.classification is ReversibilityClass.REVERSIBLE_WITH_BACKUP
    assert r.backup_required is True


def test_mkdir_fully_reversible(tmp_path: Path):
    r = _rev(FilesystemOperation.MKDIR, "d", tmp_path)
    assert r.classification is ReversibilityClass.FULLY_REVERSIBLE


def test_move_to_empty_fully_reversible(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    r = _rev(
        FilesystemOperation.MOVE, "a.txt", tmp_path, destination="b.txt"
    )
    assert r.classification is ReversibilityClass.FULLY_REVERSIBLE


def test_move_over_existing_requires_backup(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    (tmp_path / "b.txt").write_text("y")
    r = _rev(
        FilesystemOperation.MOVE, "a.txt", tmp_path,
        destination="b.txt", overwrite=True,
    )
    assert r.classification is ReversibilityClass.REVERSIBLE_WITH_BACKUP
    assert r.backup_required is True


def test_truncated_impact_is_unknown(tmp_path: Path):
    (tmp_path / "d").mkdir()
    truncated = ImpactAssessment(direct_path_count=1, traversal_truncated=True)
    r = _rev(
        FilesystemOperation.DELETE, "d", tmp_path, impact=truncated, recursive=True
    )
    assert r.classification is ReversibilityClass.UNKNOWN
    assert r.backup_available is False


def test_backup_unavailable_when_disabled(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    cfg = make_config(tmp_path, backup_enabled=False)
    src = assess_path("a.txt", cfg)
    req = FilesystemActionRequest(
        operation=FilesystemOperation.WRITE, path="a.txt", content="y", overwrite=True
    )
    imp = assess_impact(req, src, None, cfg)
    r = assess_reversibility(
        req, src, None, GitPathStatus(repository_detected=False), imp, cfg
    )
    assert r.backup_required is True
    assert r.backup_available is False
