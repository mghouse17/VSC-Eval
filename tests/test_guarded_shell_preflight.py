"""Structural preflight rejection tests (S1-S8, S11)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from voscus.guarded_shell import preflight
from voscus.guarded_shell.errors import (
    DangerousEnvironmentError,
    DestructiveCommandError,
    ExecutableNotFoundError,
    ExecutableUntrustedError,
    InterpreterModeBlockedError,
    InvalidRequestError,
    InvalidStdinError,
    PrivilegeDeniedError,
    UnsupportedShellBehaviorError,
    WorkspaceEscapeError,
)
from voscus.guarded_shell.models import (
    NetworkDeclaration,
    ShellActionRequest,
    StdinMode,
    StdinPolicy,
)
from tests.guarded_shell_support import ACTOR, PYEXE, make_config, make_inspector


def _assess(tmp_path, **kw):
    cfg = make_config(tmp_path)
    req = ShellActionRequest(**kw)
    return preflight.assess(req, ACTOR, cfg, git_inspector=make_inspector())


def test_nul_argument_rejected(tmp_path: Path):
    with pytest.raises(UnsupportedShellBehaviorError):
        _assess(tmp_path, executable=PYEXE, arguments=("a\x00b",))


def test_shell_command_mode_rejected(tmp_path: Path):
    with pytest.raises(UnsupportedShellBehaviorError):
        _assess(tmp_path, executable="bash", arguments=("-c", "echo hi"))


def test_inline_interpreter_rejected(tmp_path: Path):
    with pytest.raises(InterpreterModeBlockedError):
        _assess(tmp_path, executable=PYEXE, arguments=("-c", "print(1)"))


def test_interactive_interpreter_rejected(tmp_path: Path):
    with pytest.raises(InterpreterModeBlockedError):
        _assess(tmp_path, executable=PYEXE, arguments=())


def test_privilege_escalation_rejected(tmp_path: Path):
    with pytest.raises(PrivilegeDeniedError):
        _assess(tmp_path, executable="sudo", arguments=("ls",))


def test_requested_privilege_rejected(tmp_path: Path):
    with pytest.raises(PrivilegeDeniedError):
        _assess(tmp_path, executable=PYEXE, arguments=("--version",),
                requested_privilege="root")


def test_destructive_command_rejected(tmp_path: Path):
    with pytest.raises(DestructiveCommandError):
        _assess(tmp_path, executable="rm", arguments=("-rf", "/"))


def test_executable_not_found_rejected(tmp_path: Path):
    with pytest.raises(ExecutableNotFoundError):
        _assess(tmp_path, executable="this-command-does-not-exist-xyz")


def test_require_allowlisted_untrusted_rejected(tmp_path: Path):
    cfg = make_config(tmp_path, require_allowlisted=True, allowed_executables={})
    req = ShellActionRequest(executable=PYEXE, arguments=("--version",))
    with pytest.raises(ExecutableUntrustedError):
        preflight.assess(req, ACTOR, cfg, git_inspector=make_inspector())


def test_working_directory_escape_rejected(tmp_path: Path):
    with pytest.raises(WorkspaceEscapeError):
        _assess(tmp_path, executable=PYEXE, arguments=("--version",),
                working_directory="../outside")


def test_declared_path_escape_rejected(tmp_path: Path):
    with pytest.raises(WorkspaceEscapeError):
        _assess(tmp_path, executable=PYEXE, arguments=("--version",),
                declared_paths=("../../etc/passwd",))


def test_dangerous_environment_rejected(tmp_path: Path):
    with pytest.raises(DangerousEnvironmentError):
        _assess(tmp_path, executable=PYEXE, arguments=("--version",),
                environment={"LD_PRELOAD": "/tmp/x.so"})


def test_oversized_stdin_rejected(tmp_path: Path):
    cfg = make_config(tmp_path, max_stdin_bytes=4)
    req = ShellActionRequest(
        executable=PYEXE, arguments=("--version",),
        stdin_policy=StdinPolicy(mode=StdinMode.BYTES, data=b"way too long"),
    )
    with pytest.raises(InvalidStdinError):
        preflight.assess(req, ACTOR, cfg, git_inspector=make_inspector())


def test_timeout_over_max_rejected(tmp_path: Path):
    cfg = make_config(tmp_path, max_timeout_seconds=10)
    req = ShellActionRequest(
        executable=PYEXE, arguments=("--version",), timeout_seconds=999
    )
    with pytest.raises(InvalidRequestError):
        preflight.assess(req, ACTOR, cfg, git_inspector=make_inspector())


def test_fingerprints_present_and_stable(tmp_path: Path):
    a1 = _assess(tmp_path, executable=PYEXE, arguments=("--version",))
    a2 = _assess(tmp_path, executable=PYEXE, arguments=("--version",))
    assert a1.request_fingerprint == a2.request_fingerprint
    assert a1.assessment_fingerprint == a2.assessment_fingerprint


def test_network_declaration_flows_to_assessment(tmp_path: Path):
    a = _assess(tmp_path, executable=PYEXE, arguments=("--version",),
                declared_network=NetworkDeclaration(required=True, hosts=("h",)))
    assert a.network.required is True
    assert a.network.observed == "unknown"
    _ = os
