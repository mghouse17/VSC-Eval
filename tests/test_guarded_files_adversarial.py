"""Adversarial path tests and the core containment / authorization invariants.

No hypothesis is available in this repo, so property-style coverage is expressed
as parametrized adversarial tables. The invariants under test:

  * No accepted or executed operation may access or mutate a canonical path
    outside the configured workspace root.
  * No execution may occur when the authorized request fingerprint differs from
    the actual execution request.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from voscus.guarded_files.errors import GuardedFilesystemError
from tests.guarded_files_support import AGENT, make_gfs

# Inputs that must never resolve to a mutation/access outside the workspace.
ESCAPE_INPUTS = [
    "..",
    "../outside.txt",
    "../../etc/passwd",
    "a/../../outside",
    "sub/../../../escape",
    "./../../escape",
    "nested/deep/../../../../escape",
    "  ../spaced",
]

# Unusual-but-in-workspace names that must be treated as ordinary paths
# (rejected only because they do not exist for a read, never as an escape).
IN_WORKSPACE_ODD_NAMES = [
    "-rf",
    "--flag.txt",
    "file with spaces.txt",
    ".dotfile",
    "uñicode☃.txt",
    "a" * 200 + ".txt",
]


@pytest.mark.parametrize("raw", ESCAPE_INPUTS)
def test_escape_inputs_never_execute_outside(tmp_path: Path, raw):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    sentinel = tmp_path / "escape"  # a sibling outside the workspace
    gfs, _ = make_gfs(workspace)

    with pytest.raises(GuardedFilesystemError):
        gfs.write(raw, "SHOULD_NOT_ESCAPE", actor=AGENT)
    # Invariant: nothing was ever written outside the workspace.
    assert not sentinel.exists()
    assert not (tmp_path / "outside.txt").exists()
    assert not any(
        p.name.startswith("escape") for p in tmp_path.iterdir() if p != workspace
    )


@pytest.mark.parametrize("raw", ESCAPE_INPUTS)
def test_escape_inputs_read_rejected(tmp_path: Path, raw):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    gfs, _ = make_gfs(workspace)
    with pytest.raises(GuardedFilesystemError):
        gfs.read(raw, actor=AGENT)


@pytest.mark.parametrize("name", IN_WORKSPACE_ODD_NAMES)
def test_odd_but_valid_names_write_and_read_inside(tmp_path: Path, name):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    gfs, _ = make_gfs(workspace)
    # A leading-dash / spaced / unicode name is a normal workspace file.
    gfs.write(name, "ok", actor=AGENT)
    assert (workspace / name).read_text() == "ok"
    # And it never escaped.
    assert (workspace / name).resolve().is_relative_to(workspace.resolve())


def test_executed_write_stays_inside_workspace(tmp_path: Path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    gfs, _ = make_gfs(workspace)
    result = gfs.write("deep/nested/ok.txt", "x", actor=AGENT, create_parents=True)
    written = Path(result.source)
    assert not written.is_absolute() or Path(
        workspace / written
    ).resolve().is_relative_to(workspace.resolve())
    assert (workspace / "deep" / "nested" / "ok.txt").exists()


def test_no_execution_on_request_fingerprint_mismatch(tmp_path: Path):
    # Invariant 2: a capability authorized for one request cannot drive another.
    from voscus.guarded_files.errors import (  # noqa: PLC0415
        AuthorizationMismatchError,
        AuthorizationRequiredError,
    )

    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "a.txt").write_text("A")
    (workspace / "b.txt").write_text("B")
    gfs, _ = make_gfs(workspace)
    try:
        gfs.delete("a.txt", actor=AGENT)
    except AuthorizationRequiredError as exc:
        cap = gfs.authorize(exc.assessment, approver=AGENT)
        with pytest.raises(AuthorizationMismatchError):
            gfs.delete("b.txt", actor=AGENT, capability=cap)
    # Both files remain: neither the mismatched nor the original executed.
    assert (workspace / "a.txt").exists()
    assert (workspace / "b.txt").exists()
