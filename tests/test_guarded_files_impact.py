"""Bounded impact counting tests."""

from __future__ import annotations

from pathlib import Path

from voscus.guarded_files.impact import assess_impact, count_tree
from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation
from voscus.guarded_files.path_guard import assess_path
from tests.guarded_files_support import make_config


def _assess(op, path, tmp_path, **kw):
    cfg = make_config(tmp_path)
    src = assess_path(path, cfg)
    dest = assess_path(kw["destination"], cfg) if kw.get("destination") else None
    req = FilesystemActionRequest(operation=op, path=path, **kw)
    return assess_impact(req, src, dest, cfg)


def test_count_tree_counts_files_and_dirs(tmp_path: Path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "f1").write_text("x")
    (tmp_path / "d" / "sub").mkdir()
    (tmp_path / "d" / "sub" / "f2").write_text("y")
    files, dirs, truncated = count_tree(str(tmp_path / "d"), 1000)
    assert files == 2
    assert dirs == 1
    assert truncated is False


def test_count_tree_truncates_at_limit(tmp_path: Path):
    (tmp_path / "d").mkdir()
    for i in range(10):
        (tmp_path / "d" / f"f{i}").write_text("x")
    _, _, truncated = count_tree(str(tmp_path / "d"), 3)
    assert truncated is True


def test_read_single_entry(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    impact = _assess(FilesystemOperation.READ, "a.txt", tmp_path)
    assert impact.total_entry_count == 1
    assert impact.multiple_entries is False


def test_delete_directory_counts_descendants(tmp_path: Path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "f1").write_text("x")
    (tmp_path / "d" / "f2").write_text("y")
    impact = _assess(FilesystemOperation.DELETE, "d", tmp_path, recursive=True)
    # 1 dir (direct) + 2 files
    assert impact.direct_path_count == 1
    assert impact.descendant_file_count == 2
    assert impact.total_entry_count == 3
    assert impact.multiple_entries is True


def test_mkdir_create_parents_enumerates(tmp_path: Path):
    impact = _assess(
        FilesystemOperation.MKDIR, "x/y/z", tmp_path, create_parents=True
    )
    assert impact.directories_to_create == ("x", "x/y", "x/y/z")
    assert impact.total_entry_count == 3


def test_mkdir_single_without_parents(tmp_path: Path):
    impact = _assess(FilesystemOperation.MKDIR, "solo", tmp_path)
    assert impact.directories_to_create == ("solo",)
    assert impact.total_entry_count == 1
