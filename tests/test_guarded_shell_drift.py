"""Bounded filesystem-drift observation tests (S7, M3)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from voscus.guarded_shell import drift as drift_mod
from voscus.guarded_shell.models import DriftCoverage
from tests.guarded_shell_support import make_config

SUPPORTS_SYMLINK = hasattr(os, "symlink")


def _cap(tmp_path, workdir=None, declared=()):
    cfg = make_config(tmp_path)
    return drift_mod.capture(cfg, str(workdir or tmp_path), tuple(declared))


def test_new_untracked_file_detected(tmp_path: Path):
    before = _cap(tmp_path)
    (tmp_path / "created.txt").write_text("x")
    after = _cap(tmp_path)
    result = drift_mod.diff(before, after)
    assert result.drift_detected is True
    assert "created.txt" in result.new_paths


def test_deleted_untracked_file_detected(tmp_path: Path):
    (tmp_path / "gone.txt").write_text("x")
    before = _cap(tmp_path)
    (tmp_path / "gone.txt").unlink()
    after = _cap(tmp_path)
    result = drift_mod.diff(before, after)
    assert "gone.txt" in result.deleted_paths


def test_no_drift_within_coverage(tmp_path: Path):
    (tmp_path / "stable.txt").write_text("x")
    before = _cap(tmp_path)
    after = _cap(tmp_path)
    result = drift_mod.diff(before, after)
    assert result.drift_detected is False
    assert result.drift_coverage in (
        DriftCoverage.COMPLETE, DriftCoverage.TRACKED_PLUS_MANIFEST
    )


def test_truncation_reports_partial_coverage(tmp_path: Path):
    for i in range(20):
        (tmp_path / f"f{i}.txt").write_text("x")
    cfg = make_config(tmp_path, max_drift_entries=5)
    snap = drift_mod.capture(cfg, str(tmp_path), ())
    assert snap.truncated is True
    result = drift_mod.diff(snap, snap)
    assert result.drift_coverage is DriftCoverage.PARTIAL


def test_excluded_dirs_downgrade_coverage(tmp_path: Path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "obj").write_text("x")
    snap = _cap(tmp_path)
    result = drift_mod.diff(snap, snap)
    assert result.drift_coverage is DriftCoverage.TRACKED_PLUS_MANIFEST
    # Nothing under .git is recorded.
    assert not any(k.startswith(".git") for k in snap.entries)


@pytest.mark.skipif(not SUPPORTS_SYMLINK, reason="symlinks unsupported")
def test_symlink_not_followed(tmp_path: Path):
    outside = tmp_path.parent / "outside_target"
    outside.mkdir()
    (outside / "secret.txt").write_text("x")
    try:
        os.symlink(outside, tmp_path / "link", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted")
    snap = _cap(tmp_path)
    # The symlink is recorded as an entry but never descended into.
    assert "link" in snap.entries
    assert snap.entries["link"][0] == "symlink"
    assert not any("secret.txt" in k for k in snap.entries)


def test_missing_scope_is_unknown_coverage(tmp_path: Path):
    missing = tmp_path / "does_not_exist"
    snap = drift_mod.capture(make_config(tmp_path), str(missing), ())
    result = drift_mod.diff(snap, snap)
    assert result.drift_coverage is DriftCoverage.UNKNOWN
