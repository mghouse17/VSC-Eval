#!/usr/bin/env python3
"""PreToolUse hook for subagent Bash. Usage: agent_bash.py git|test. Fails closed."""
import json
import shlex
import sys

READ_ONLY = {"diff", "log", "show", "status", "ls-files", "rev-parse", "blame"}
BANNED = ("--output", "--ext-diff", "--textconv", "--no-index")
SHELL = (";", "&", "|", "`", "$", ">", "<", "\n", "\r")


def allowed(command: str, mode: str) -> bool:
    """Return True only for a single command permitted in this mode."""
    if any(token in command for token in SHELL):
        return False
    argv = shlex.split(command)
    if len(argv) >= 2 and argv[0] == "git" and argv[1] in READ_ONLY:
        # Git accepts abbreviated long options, so match prefixes both ways.
        names = [a.split("=", 1)[0] for a in argv[2:] if a.startswith("--") and len(a) > 2]
        return not any(b.startswith(n) or n.startswith(b) for n in names for b in BANNED)
    return (mode == "test" and len(argv) >= 3 and argv[0] in ("python", "python3")
            and argv[1] == "-m" and argv[2] in ("pytest", "pylint"))


def main() -> int:
    """Exit 2 (block) unless the command is explicitly allowed."""
    try:
        command = json.load(sys.stdin)["tool_input"]["command"]
        if allowed(command, sys.argv[1]):
            return 0
    except Exception:  # pylint: disable=broad-exception-caught
        pass
    print("Blocked: one allowed command per call, no pipes, redirects or $. "
          "Use the Read, Grep and Glob tools for searching.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
