"""Facade operation tests: decisions, authorization lifecycle, TOCTOU (D7-D10)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from voscus.guarded_shell.errors import (
    AuthorizationAlreadyUsedError,
    AuthorizationMismatchError,
    AuthorizationRequiredError,
    OperationBlockedError,
    PreflightStaleError,
)
from voscus.guarded_shell.models import NetworkDeclaration, ShellPublicOutcome
from tests.guarded_shell_support import (
    ACTOR,
    APPROVER,
    PYEXE,
    make_config,
    make_shell,
    make_trusted_copy,
)


def test_allow_executes(tmp_path: Path):
    shell, _ = make_shell(tmp_path)
    result = shell.run(PYEXE, ["--version"], actor=ACTOR)
    assert result.decision == "ALLOW"
    assert result.public_outcome is ShellPublicOutcome.SUCCEEDED
    assert result.exit_code == 0


def test_warn_build_executes(tmp_path: Path):
    # A trusted "build"-category executable with no args (not an info flag) → WARN.
    make_exe = make_trusted_copy("make", tmp_path.parent)
    cfg = make_config(tmp_path, allowed_executables={os.path.normcase(make_exe): None})
    shell, _ = make_shell(tmp_path, config=cfg)
    result = shell.run(make_exe, [], actor=ACTOR)
    assert result.decision == "WARN"
    # It executed (exit code is incidental to the governance decision).
    assert result.audit_outcome.value.startswith("process_exited")


def test_escalate_then_authorize_executes(tmp_path: Path):
    shell, _ = make_shell(tmp_path)
    try:
        shell.run(PYEXE, ["--version"], actor=ACTOR,
                  declared_network=NetworkDeclaration(required=True))
        pytest.fail("expected ESCALATE")
    except AuthorizationRequiredError as exc:
        cap = shell.authorize(exc.assessment, approver=APPROVER)
        result = shell.run(PYEXE, ["--version"], actor=ACTOR,
                           declared_network=NetworkDeclaration(required=True),
                           capability=cap)
        assert result.public_outcome is ShellPublicOutcome.SUCCEEDED


def test_capability_single_use(tmp_path: Path):
    shell, _ = make_shell(tmp_path)
    try:
        shell.run(PYEXE, ["--version"], actor=ACTOR,
                  declared_network=NetworkDeclaration(required=True))
    except AuthorizationRequiredError as exc:
        cap = shell.authorize(exc.assessment, approver=APPROVER)
        shell.run(PYEXE, ["--version"], actor=ACTOR,
                  declared_network=NetworkDeclaration(required=True), capability=cap)
        with pytest.raises(AuthorizationAlreadyUsedError):
            shell.run(PYEXE, ["--version"], actor=ACTOR,
                      declared_network=NetworkDeclaration(required=True), capability=cap)


def test_fingerprint_mismatch_rejected(tmp_path: Path):
    shell, _ = make_shell(tmp_path)
    try:
        shell.run(PYEXE, ["--version"], actor=ACTOR,
                  declared_network=NetworkDeclaration(required=True))
    except AuthorizationRequiredError as exc:
        cap = shell.authorize(exc.assessment, approver=APPROVER)
        # Different arguments → different request fingerprint.
        with pytest.raises(AuthorizationMismatchError):
            shell.run(PYEXE, ["-V"], actor=ACTOR,
                      declared_network=NetworkDeclaration(required=True), capability=cap)


def test_executable_replaced_before_spawn_is_stale(tmp_path: Path):
    exe = make_trusted_copy("tool", tmp_path.parent)
    cfg = make_config(tmp_path, allowed_executables={os.path.normcase(exe): None})
    shell, _ = make_shell(tmp_path, config=cfg)
    try:
        shell.run(exe, ["--version"], actor=ACTOR,
                  declared_network=NetworkDeclaration(required=True))
    except AuthorizationRequiredError as exc:
        cap = shell.authorize(exc.assessment, approver=APPROVER)
        # Replace the executable's bytes → hash changes → assessment fingerprint stale.
        with open(exe, "ab") as handle:
            handle.write(b"\n# tampered\n")
        with pytest.raises(PreflightStaleError):
            shell.run(exe, ["--version"], actor=ACTOR,
                      declared_network=NetworkDeclaration(required=True), capability=cap)


def test_protected_voscus_declared_path_blocked(tmp_path: Path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("[core]")
    shell, _ = make_shell(tmp_path)
    with pytest.raises(OperationBlockedError):
        shell.run(PYEXE, ["--version"], actor=ACTOR,
                  declared_paths=(".git/config",))
