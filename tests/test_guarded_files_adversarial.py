"""Adversarial path tests and the core containment / authorization invariants.

No hypothesis is available in this repo, so property-style coverage is expressed
as parametrized adversarial tables. The invariants under test:

  * No accepted or executed operation may access or mutate a canonical path
    outside the configured workspace root.
  * No execution may occur when the approved request differs from the request
    actually being executed.
  * No agent may authorize its own escalation.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from voscus.approvals.authorization import (
    ApprovalNotAuthorizableError,
    ApprovalProvenanceError,
)
from voscus.db.service import DatabaseService
from voscus.db.operation_ledger import LedgerConflictError
from voscus.guarded_files.errors import (
    AuthorizationRequiredError,
    GuardedFilesystemError,
)
from tests.approval_flow_support import escalate_and_approve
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
        gfs.write(raw, "SHOULD_NOT_ESCAPE", actor=AGENT, operation_key="legacy-test-operation")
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
        gfs.read(raw, actor=AGENT, operation_key="legacy-test-operation")


@pytest.mark.parametrize("name", IN_WORKSPACE_ODD_NAMES)
def test_odd_but_valid_names_write_and_read_inside(tmp_path: Path, name):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    gfs, _ = make_gfs(workspace)
    # A leading-dash / spaced / unicode name is a normal workspace file.
    gfs.write(name, "ok", actor=AGENT, operation_key="legacy-test-operation")
    assert (workspace / name).read_text() == "ok"
    # And it never escaped.
    assert (workspace / name).resolve().is_relative_to(workspace.resolve())


def test_executed_write_stays_inside_workspace(tmp_path: Path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    gfs, _ = make_gfs(workspace)
    result = gfs.write("deep/nested/ok.txt", "x", actor=AGENT, operation_key="legacy-test-operation", create_parents=True)
    written = Path(result.source)
    assert not written.is_absolute() or Path(
        workspace / written
    ).resolve().is_relative_to(workspace.resolve())
    assert (workspace / "deep" / "nested" / "ok.txt").exists()


def test_no_execution_on_request_binding_mismatch(tmp_path: Path):
    # Invariant 2: an approval granted for one request cannot drive another.
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "a.txt").write_text("A")
    (workspace / "b.txt").write_text("B")
    gfs, conn = make_gfs(workspace)
    approval_id = escalate_and_approve(
        conn, lambda: gfs.delete("a.txt", actor=AGENT, operation_key="legacy-test-operation"), AuthorizationRequiredError
    )
    with pytest.raises(LedgerConflictError):
        gfs.delete("b.txt", actor=AGENT, operation_key="legacy-test-operation", approval_id=approval_id)
    # Both files remain: neither the mismatched nor the original executed.
    assert (workspace / "a.txt").exists()
    assert (workspace / "b.txt").exists()


def test_filesystem_self_authorization_probe_fails(tmp_path: Path):
    """Invariant 3: an agent cannot approve its own ESCALATE, by any route.

    This is the bypass audit Gate 1 exists to close. Before it, the agent
    called ``gfs.authorize(assessment, approver=AGENT)`` and executed. Every
    door it could try is checked here, and the file is still there at the end.
    """
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "a.txt").write_text("A")
    gfs, conn = make_gfs(workspace)

    # There is no method to mint an approver capability from an identity.
    assert not hasattr(gfs, "authorize")

    with pytest.raises(AuthorizationRequiredError) as escalated:
        gfs.delete("a.txt", actor=AGENT, operation_key="legacy-test-operation")
    approval_id = escalated.value.approval_id
    assert approval_id

    # The pending approval it was handed authorizes nothing.
    with pytest.raises(ApprovalNotAuthorizableError):
        gfs.delete("a.txt", actor=AGENT, operation_key="legacy-test-operation", approval_id=approval_id)

    # Nor does resolving it as itself: that records self-asserted provenance,
    # and only an authenticated reviewer may authorize an execution.
    DatabaseService(conn).resolve_approval(
        approval_id=approval_id, outcome="approved",
        reason="approved by the agent itself", reviewed_by=AGENT.actor_id,
    )
    with pytest.raises(ApprovalProvenanceError):
        gfs.delete("a.txt", actor=AGENT, operation_key="legacy-test-operation", approval_id=approval_id)

    assert (workspace / "a.txt").read_text() == "A"
    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 0
