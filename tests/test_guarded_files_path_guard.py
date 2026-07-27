"""Workspace containment and symlink/special-file rejection tests."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from voscus.guarded_files.errors import (
    SpecialFileError,
    SymlinkEscapeError,
    WorkspaceEscapeError,
)
from voscus.guarded_files.models import PathObjectType
from voscus.guarded_files.path_guard import assess_path, is_within, relative_to_workspace
from tests.guarded_files_support import make_config

SUPPORTS_SYMLINK = hasattr(os, "symlink")


def _cfg(tmp_path: Path):
    return make_config(tmp_path)


def test_relative_path_inside_workspace(tmp_path: Path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "a.txt").write_text("x")
    result = assess_path("sub/a.txt", _cfg(tmp_path))
    assert result.inside_workspace is True
    assert result.workspace_relative == "sub/a.txt"
    assert result.exists is True
    assert result.object_type is PathObjectType.FILE


def test_absolute_path_inside_workspace(tmp_path: Path):
    (tmp_path / "a.txt").write_text("x")
    result = assess_path(str(tmp_path / "a.txt"), _cfg(tmp_path))
    assert result.inside_workspace is True
    assert result.workspace_relative == "a.txt"


def test_dotdot_traversal_rejected(tmp_path: Path):
    with pytest.raises(WorkspaceEscapeError):
        assess_path("../outside.txt", _cfg(tmp_path))


def test_absolute_outside_rejected(tmp_path: Path):
    other = tmp_path.parent / "somewhere_else"
    with pytest.raises(WorkspaceEscapeError):
        assess_path(str(other / "x.txt"), _cfg(tmp_path))


def test_sibling_prefix_directory_rejected(tmp_path: Path):
    # A sibling like /workspace2 must never count as inside /workspace.
    sibling = tmp_path.parent / (tmp_path.name + "2")
    sibling.mkdir()
    (sibling / "x.txt").write_text("x")
    with pytest.raises(WorkspaceEscapeError):
        assess_path(str(sibling / "x.txt"), _cfg(tmp_path))


def test_repeated_separators_normalized(tmp_path: Path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "a.txt").write_text("x")
    result = assess_path("sub//a.txt", _cfg(tmp_path))
    assert result.inside_workspace is True
    assert result.workspace_relative == "sub/a.txt"


def test_nonexistent_destination_inside_workspace(tmp_path: Path):
    result = assess_path("sub/new.txt", _cfg(tmp_path))
    assert result.inside_workspace is True
    assert result.exists is False
    assert result.object_type is PathObjectType.MISSING
    assert result.closest_existing_parent is not None


def test_is_within_and_relative_helpers(tmp_path: Path):
    assert is_within(tmp_path, tmp_path) is True
    assert is_within(tmp_path / "a", tmp_path) is True
    assert is_within(tmp_path.parent, tmp_path) is False
    assert relative_to_workspace(tmp_path, tmp_path) == "."


@pytest.mark.skipif(not SUPPORTS_SYMLINK, reason="symlinks unsupported")
def test_symlink_file_target_rejected(tmp_path: Path):
    outside = tmp_path.parent / "target.txt"
    outside.write_text("secret")
    link = tmp_path / "link.txt"
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted")
    with pytest.raises(SymlinkEscapeError):
        assess_path("link.txt", _cfg(tmp_path))


@pytest.mark.skipif(not SUPPORTS_SYMLINK, reason="symlinks unsupported")
def test_symlinked_parent_component_rejected(tmp_path: Path):
    outside_dir = tmp_path.parent / "outside_dir"
    outside_dir.mkdir()
    link_dir = tmp_path / "linkdir"
    try:
        os.symlink(outside_dir, link_dir, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted")
    with pytest.raises((SymlinkEscapeError, WorkspaceEscapeError)):
        assess_path("linkdir/child.txt", _cfg(tmp_path))


@pytest.mark.skipif(os.name == "nt", reason="FIFO unsupported on Windows")
def test_special_file_rejected(tmp_path: Path):
    fifo = tmp_path / "pipe"
    try:
        os.mkfifo(fifo)  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        pytest.skip("mkfifo not available")
    with pytest.raises(SpecialFileError):
        assess_path("pipe", _cfg(tmp_path))
