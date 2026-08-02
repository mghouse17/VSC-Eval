"""Interpreter-mode classification (S8).

Distinguishes how an interpreter is invoked so inline/interactive/shell-command
modes can be BLOCKed while script/module execution ESCALATEs (with the script
content hash bound into the fingerprints). Ordinary (non-interpreter) executables
are classified ``NOT_INTERPRETER`` and are unaffected.
"""

from __future__ import annotations

import os
import re

from voscus.guarded_shell.models import SHELL_INTERPRETERS, InterpreterMode

__all__ = ["classify", "LANGUAGE_INTERPRETERS"]

LANGUAGE_INTERPRETERS: frozenset[str] = frozenset(
    {"python", "python3", "python2", "node", "nodejs", "ruby", "perl", "php",
     "python.exe", "node.exe", "ruby.exe", "perl.exe", "php.exe"}
)

# Shell-command flags (case-insensitive): sh -c, cmd /c, powershell -Command.
_SHELL_COMMAND_FLAGS = frozenset({"-c", "/c", "-command", "/command"})
# Inline-code flags for language interpreters (case-sensitive).
_INLINE_FLAGS = frozenset({"-c", "-e", "--eval", "-r"})
# Benign info flags: a flag-only invocation of these exits immediately (not a REPL).
_INFO_FLAGS = frozenset({"--version", "-v", "-V", "-VV", "--help", "-h", "/?"})
_VERSIONED_PYTHON = re.compile(r"python(?:\d+(?:\.\d+)*)?(?:\.exe)?\Z")


def _only_info_flags(arguments: tuple[str, ...]) -> bool:
    return bool(arguments) and all(a.lower() in _INFO_FLAGS for a in arguments)


def _basename(executable: str) -> str:
    return os.path.basename(executable).lower()


def _is_language_interpreter(name: str) -> bool:
    """Recognize fixed names and version-qualified Python executables."""
    return name in LANGUAGE_INTERPRETERS or _VERSIONED_PYTHON.fullmatch(name) is not None


def classify(  # pylint: disable=too-many-return-statements
    executable: str, arguments: tuple[str, ...]
) -> InterpreterMode:
    """Classify the interpreter mode of ``executable`` + ``arguments``."""
    name = _basename(executable)
    if name in SHELL_INTERPRETERS:
        if any(a.lower() in _SHELL_COMMAND_FLAGS for a in arguments):
            return InterpreterMode.SHELL_COMMAND
        if _only_info_flags(arguments):
            return InterpreterMode.NOT_INTERPRETER  # e.g. `bash --version`
        # A shell interpreter invoked without an explicit command flag is still
        # high-risk (it may read a script path or start interactively); treat as
        # interactive so it is BLOCKed rather than mis-assessed.
        return InterpreterMode.INTERACTIVE
    if _is_language_interpreter(name):
        if any(a in _INLINE_FLAGS for a in arguments):
            return InterpreterMode.INLINE_CODE
        if "-m" in arguments:
            return InterpreterMode.MODULE
        non_flags = [a for a in arguments if not a.startswith("-")]
        if non_flags:
            return InterpreterMode.SCRIPT_FILE
        if _only_info_flags(arguments):
            return InterpreterMode.NOT_INTERPRETER  # e.g. `python --version`
        return InterpreterMode.INTERACTIVE  # bare REPL / flag-only startup
    return InterpreterMode.NOT_INTERPRETER


def first_script_arg(arguments: tuple[str, ...]) -> str | None:
    """Return the first non-flag argument (the script path) or None."""
    for arg in arguments:
        if not arg.startswith("-"):
            return arg
    return None
