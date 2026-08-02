"""Interpreter-mode classification tests (S1, S8)."""

from __future__ import annotations

import pytest

from voscus.guarded_shell.interpreters import classify
from voscus.guarded_shell.models import InterpreterMode


@pytest.mark.parametrize(
    ("executable", "args", "expected"),
    [
        ("git", ("status",), InterpreterMode.NOT_INTERPRETER),
        # literal metacharacters in ordinary argv are NOT shell execution (S1)
        ("git", ("grep", "feature/*"), InterpreterMode.NOT_INTERPRETER),
        ("grep", ("a|b", "file"), InterpreterMode.NOT_INTERPRETER),
        # shell-command modes
        ("bash", ("-c", "echo hi"), InterpreterMode.SHELL_COMMAND),
        ("sh", ("-c", "ls"), InterpreterMode.SHELL_COMMAND),
        ("cmd", ("/c", "dir"), InterpreterMode.SHELL_COMMAND),
        ("powershell", ("-Command", "Get-ChildItem"), InterpreterMode.SHELL_COMMAND),
        ("pwsh", ("-Command", "ls"), InterpreterMode.SHELL_COMMAND),
        # inline code
        ("python", ("-c", "print(1)"), InterpreterMode.INLINE_CODE),
        ("python3.12", ("-c", "print(1)"), InterpreterMode.INLINE_CODE),
        ("python3.12.exe", ("-c", "print(1)"), InterpreterMode.INLINE_CODE),
        ("node", ("-e", "console.log(1)"), InterpreterMode.INLINE_CODE),
        ("ruby", ("-e", "puts 1"), InterpreterMode.INLINE_CODE),
        # interactive
        ("python", (), InterpreterMode.INTERACTIVE),
        ("python3.12", (), InterpreterMode.INTERACTIVE),
        ("bash", (), InterpreterMode.INTERACTIVE),
        # module / script
        ("python", ("-m", "http.server"), InterpreterMode.MODULE),
        ("python", ("script.py",), InterpreterMode.SCRIPT_FILE),
        ("python", ("-X", "dev", "script.py"), InterpreterMode.SCRIPT_FILE),
        # benign info flags
        ("python", ("--version",), InterpreterMode.NOT_INTERPRETER),
        ("bash", ("--version",), InterpreterMode.NOT_INTERPRETER),
    ],
)
def test_classify(executable, args, expected):
    assert classify(executable, args) is expected


def test_absolute_interpreter_path_classified_by_basename():
    assert classify("/usr/bin/python3", ("-c", "x")) is InterpreterMode.INLINE_CODE
