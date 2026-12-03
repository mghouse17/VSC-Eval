"""PreToolUse guardrail for AI coding agents working in this repository.

Reads the hook payload on stdin and answers with a permission decision:

* deny  -- never acceptable here (force push, skipping hooks, editing a shipped
           migration, touching secret files);
* ask   -- sometimes right, but the user decides (full test suite, pushing to
           master, discarding work, changing policy/CI/enforcement contracts);
* allow -- everything else falls through to the normal permission flow.

The hook fails open (exit 1, message to the user) if its own input is malformed:
a bug in a developer guardrail must not block all work. CI remains the hard gate.
"""

from __future__ import annotations

import json
import re
import shlex
import sys
from pathlib import Path

MIGRATION = re.compile(r"(^|/)src/voscus/db/migrations/\d{3}_[^/]+\.sql$")
SECRET_FILE = re.compile(r"(^|/)(\.env(\.(?!example$)[^/]+)?|[^/]+\.(pem|key|p12|pfx))$")
GUARDED_CONFIG = re.compile(
    r"(^|/)(policies/[^/]+\.ya?ml|config/phase1_[^/]+|\.github/workflows/[^/]+"
    r"|containment/[^/]+|docker-compose[^/]*\.ya?ml|Dockerfile[^/]*|gunicorn\.conf\.py)$"
)
FULL_SUITE_SCRIPTS = ("scripts/test.cmd", "scripts/test.ps1", "scripts/quality.cmd",
                      "scripts/quality.ps1")
PROTECTED_BRANCHES = {"master", "main"}


def _decision(kind: str, reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                   "permissionDecision": kind,
                                   "permissionDecisionReason": reason}}


def _tokens(command: str) -> list[str]:
    try:
        return shlex.split(command, posix=True)
    except ValueError:
        return command.split()


def _strip_prefixes(args: list[str]) -> list[str]:
    """Drop leading VAR=value assignments and `timeout N` so args[0] is the program."""
    while args:
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", args[0]):
            args = args[1:]
        elif args[0] == "timeout":
            args = args[2:] if len(args) > 1 and args[1][:1].isdigit() else args[1:]
        else:
            break
    return args


def _segments(command: str) -> list[list[str]]:
    """Split a shell line on ; && || | so each simple command is checked alone."""
    return [_strip_prefixes(_tokens(part))
            for part in re.split(r"&&|\|\||;|\|", command) if part.strip()]


def _pytest_start(args: list[str]) -> int | None:
    """Index just past `pytest` when this command runs pytest, else None."""
    return _program_start(args, ("pytest", "py.test"))


def _check_git(args: list[str]) -> dict | None:  # pylint: disable=too-many-return-statements  # one early return per rule
    if "--no-verify" in args:
        return _decision("deny", "Do not skip git hooks (--no-verify). Fix the failure.")
    if not args or args[0] != "git":
        return None
    sub = next((a for a in args[1:] if not a.startswith("-")), "")
    if sub == "push":
        if any(a in ("--force", "-f") or (a.startswith("+") and len(a) > 1)
               for a in args):
            return _decision("deny", "Force push rewrites shared history. Not allowed.")
        if "--force-with-lease" in args or any(a.startswith("--force-with-lease=")
                                               for a in args):
            return _decision("ask", "Force-with-lease push: confirm with the user.")
        targets = {part.split(":")[-1] for part in args[2:] if not part.startswith("-")}
        if targets & PROTECTED_BRANCHES:
            return _decision("ask", "Pushing to master/main: the user merges, not the "
                                    "agent. Confirm before pushing.")
    if sub == "reset" and "--hard" in args:
        return _decision("ask", "git reset --hard discards work. Confirm with the user.")
    if sub == "clean" and any(a.startswith("-") and "f" in a for a in args):
        return _decision("ask", "git clean -f deletes untracked files. Confirm first.")
    if sub in ("checkout", "restore") and "." in args:
        return _decision("ask", "This discards local changes. Confirm with the user.")
    return None


def _program_start(args: list[str], names: tuple[str, ...]) -> int | None:
    """Index just past the program when this command runs one of ``names``."""
    for index, arg in enumerate(args):
        name = arg.replace("\\", "/").rsplit("/", 1)[-1]
        if name in names and (index == 0 or args[index - 1] == "-m"):
            return index + 1
    return None


def _is_single_file(target: str) -> bool:
    """`tests/test_x.py` or `tests/test_x.py::test_y`, never a directory."""
    return target.split("::", 1)[0].endswith(".py")


def _check_tests(args: list[str], command: str) -> dict | None:
    """Agents verify one change at a time: named test files, never whole components."""
    if any(script in command for script in FULL_SUITE_SCRIPTS):
        return _decision("ask", "This runs the full quality gate. CI already runs it on "
                                "every push; ask the user before spending the time.")
    if re.search(r"-m\s+benchmarks\.", command):
        return _decision("ask", "Full benchmark runs take minutes. Ask the user first; "
                                "tests/test_benchmarks.py covers them at small scale.")
    start = _pytest_start(args)
    if start is not None:
        targets = [a.replace("\\", "/") for a in args[start:] if not a.startswith("-")
                   and a.replace("\\", "/").startswith(("tests", "benchmarks"))]
        if not targets or not all(_is_single_file(t) for t in targets):
            return _decision("ask", "Name individual test files (pytest tests/test_x.py), "
                                    "not the whole suite or a test directory. CI runs "
                                    "everything on push.")
        return None
    start = _program_start(args, ("pylint",))
    if start is not None:
        targets = [a for a in args[start:] if not a.startswith("-")]
        if not targets or not all(t.endswith(".py") for t in targets):
            return _decision("ask", "Lint only the files you changed (pylint path/to/x.py). "
                                    "CI lints all of src/.")
    return None


def _check_secrets_in_command(args: list[str]) -> dict | None:
    for arg in args:
        if SECRET_FILE.search(arg.replace("\\", "/")):
            return _decision("deny", f"{arg!r} looks like a secret file. Agents must not "
                                     "read or print secrets.")
    return None


def _check_rm(args: list[str]) -> dict | None:
    if not args or args[0] != "rm":
        return None
    recursive = any(a.startswith("-") and ("r" in a or "R" in a) for a in args[1:]) or \
        "--recursive" in args
    if not recursive:
        return None
    paths = [a for a in args[1:] if not a.startswith("-")]
    if paths and all(p.startswith(("/tmp/", "/tmp")) for p in paths):
        return None
    return _decision("ask", "Recursive delete outside /tmp. Confirm with the user.")


def check_bash(command: str) -> dict | None:
    """Return a decision for a Bash command, or None to fall through."""
    for args in _segments(command):
        for check in (_check_git, _check_rm, _check_secrets_in_command):
            result = check(args)
            if result is not None:
                return result
        result = _check_tests(args, command)
        if result is not None:
            return result
    return None


def check_file(tool: str, file_path: str, project_dir: Path) -> dict | None:
    """Return a decision for a file read or edit, or None to fall through."""
    path = file_path.replace("\\", "/")
    if SECRET_FILE.search(path):
        return _decision("deny", "Secret files are off limits to agents.")
    if tool == "Read":
        return None
    target = Path(file_path)
    if not target.is_absolute():
        target = project_dir / target
    if MIGRATION.search(path) and target.exists():
        return _decision("deny", "Shipped migrations are forward-only and never edited. "
                                 "Add the next numbered migration instead "
                                 "(see the add-migration skill).")
    if GUARDED_CONFIG.search(path):
        return _decision("ask", "This file changes product policy, CI or the enforcement "
                                "boundary. Confirm the change with the user.")
    return None


def main() -> int:
    try:
        payload = json.load(sys.stdin)
        tool = payload["tool_name"]
        tool_input = payload.get("tool_input") or {}
        project_dir = Path(payload.get("cwd") or ".")
    except (ValueError, KeyError, TypeError) as exc:
        print(f"pre_tool_use hook could not parse its input: {exc}", file=sys.stderr)
        return 1
    result = None
    if tool == "Bash":
        result = check_bash(str(tool_input.get("command", "")))
    elif tool in ("Edit", "Write", "MultiEdit", "NotebookEdit", "Read"):
        file_path = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
        result = check_file(tool, str(file_path), project_dir)
    if result is not None:
        print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
