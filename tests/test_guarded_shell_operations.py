"""Facade operation tests: decisions, authorization lifecycle, TOCTOU (D7-D10)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from voscus.approvals.authorization import (
    ApprovalBindingMismatchError,
    ApprovalNotAuthorizableError,
    ApprovalProvenanceError,
)
from voscus.db.service import DatabaseService
from voscus.db.operation_ledger import LedgerConflictError
from voscus.guarded_shell.errors import (
    AuthorizationRequiredError,
    OperationBlockedError,
)
from voscus.guarded_shell.models import NetworkDeclaration, ShellPublicOutcome
from tests.approval_flow_support import approved_run, escalate_and_approve
from tests.guarded_shell_support import (
    ACTOR,
    PYEXE,
    make_config,
    make_shell,
    make_trusted_copy,
)


def test_allow_executes(tmp_path: Path):
    shell, _ = make_shell(tmp_path)
    result = shell.run(PYEXE, ["--version"], actor=ACTOR, operation_key="legacy-shell-operation")
    assert result.decision == "ALLOW"
    assert result.public_outcome is ShellPublicOutcome.SUCCEEDED
    assert result.exit_code == 0


def test_warn_build_executes(tmp_path: Path):
    # A trusted "build"-category executable with no args (not an info flag) → WARN.
    make_exe = make_trusted_copy("make", tmp_path.parent)
    cfg = make_config(tmp_path, allowed_executables={os.path.normcase(make_exe): None})
    shell, _ = make_shell(tmp_path, config=cfg)
    result = shell.run(make_exe, [], actor=ACTOR, operation_key="legacy-shell-operation")
    assert result.decision == "WARN"
    # It executed (exit code is incidental to the governance decision).
    assert result.audit_outcome.value.startswith("process_exited")


def _networked(shell, args, approval_id):
    return shell.run(PYEXE, args, actor=ACTOR, operation_key="legacy-shell-operation",
                     declared_network=NetworkDeclaration(required=True),
                     approval_id=approval_id)


def test_escalate_then_approve_executes(tmp_path: Path):
    shell, conn = make_shell(tmp_path)
    result = approved_run(
        conn,
        lambda aid: _networked(shell, ["--version"], aid),
        AuthorizationRequiredError,
    )
    assert result.public_outcome is ShellPublicOutcome.SUCCEEDED


def test_a_spent_approval_cannot_be_spent_again(tmp_path: Path):
    shell, conn = make_shell(tmp_path)
    approval_id = escalate_and_approve(
        conn, lambda: _networked(shell, ["--version"], None), AuthorizationRequiredError
    )
    _networked(shell, ["--version"], approval_id)
    replay = _networked(shell, ["--version"], approval_id)
    assert replay.exit_code == 0
    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 1


def test_approval_for_one_command_cannot_run_another(tmp_path: Path):
    shell, conn = make_shell(tmp_path)
    approval_id = escalate_and_approve(
        conn, lambda: _networked(shell, ["--version"], None), AuthorizationRequiredError
    )
    # Different arguments → different request digest → a different action.
    with pytest.raises(LedgerConflictError):
        _networked(shell, ["-V"], approval_id)


def test_executable_replaced_after_approval_is_refused(tmp_path: Path):
    exe = make_trusted_copy("tool", tmp_path.parent)
    cfg = make_config(tmp_path, allowed_executables={os.path.normcase(exe): None})
    shell, conn = make_shell(tmp_path, config=cfg)
    approval_id = escalate_and_approve(
        conn,
        lambda: shell.run(exe, ["--version"], actor=ACTOR, operation_key="legacy-shell-operation",
                          declared_network=NetworkDeclaration(required=True)),
        AuthorizationRequiredError,
    )
    # Replace the executable's bytes → its hash changes → the assessment the
    # operator approved no longer describes what would run.
    with open(exe, "ab") as handle:
        handle.write(b"\n# tampered\n")
    with pytest.raises(ApprovalBindingMismatchError):
        shell.run(exe, ["--version"], actor=ACTOR, operation_key="legacy-shell-operation",
                  declared_network=NetworkDeclaration(required=True),
                  approval_id=approval_id)


def test_shell_self_authorization_probe_fails(tmp_path: Path):
    """An agent cannot approve its own escalated command, by any route.

    Before audit Gate 1 this was `shell.authorize(assessment, approver=ACTOR)`
    followed by a run. Every remaining door is tried here.
    """
    shell, conn = make_shell(tmp_path)
    assert not hasattr(shell, "authorize")

    with pytest.raises(AuthorizationRequiredError) as escalated:
        _networked(shell, ["--version"], None)
    approval_id = escalated.value.approval_id
    assert approval_id

    # The pending approval it was handed authorizes nothing.
    with pytest.raises(ApprovalNotAuthorizableError):
        _networked(shell, ["--version"], approval_id)

    # Resolving it as itself records self-asserted provenance, which is refused.
    DatabaseService(conn).resolve_approval(
        approval_id=approval_id, outcome="approved",
        reason="approved by the agent itself", reviewed_by=ACTOR.actor_id,
    )
    with pytest.raises(ApprovalProvenanceError):
        _networked(shell, ["--version"], approval_id)

    assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 0


def test_protected_voscus_declared_path_blocked(tmp_path: Path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("[core]")
    shell, _ = make_shell(tmp_path)
    with pytest.raises(OperationBlockedError):
        shell.run(PYEXE, ["--version"], actor=ACTOR, operation_key="legacy-shell-operation",
                  declared_paths=(".git/config",))
