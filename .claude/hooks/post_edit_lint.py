"""PostToolUse hook: lint a Python file under src/ right after an agent edits it.

Silent when the file is clean, so a passing edit costs no context. On findings
it prints at most MAX_LINES of pylint output and exits 2, which feeds them back
to the agent so it fixes them while the change is fresh, instead of discovering
them in CI. The repository's lint gate is 10.00/10 (pyproject.toml).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

MAX_LINES = 20
TIMEOUT_SECONDS = 90


def lint_target(file_path: str, project_dir: Path) -> Path | None:
    """Return the file to lint, or None when it is outside the lint gate."""
    if not file_path.endswith(".py"):
        return None
    target = Path(file_path)
    if not target.is_absolute():
        target = project_dir / target
    try:
        relative = target.resolve().relative_to(project_dir.resolve())
    except ValueError:
        return None
    if relative.parts[:1] != ("src",) or not target.exists():
        return None
    return target


def main() -> int:
    try:
        payload = json.load(sys.stdin)
        tool_input = payload.get("tool_input") or {}
        project_dir = Path(payload.get("cwd") or ".")
    except (ValueError, TypeError) as exc:
        print(f"post_edit_lint hook could not parse its input: {exc}", file=sys.stderr)
        return 1
    target = lint_target(str(tool_input.get("file_path", "")), project_dir)
    if target is None:
        return 0
    env = {**os.environ, "PYTHONPATH": str(project_dir / "src")}
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pylint", "--score=n", "--reports=n", str(target)],
            cwd=project_dir, env=env, capture_output=True, text=True,
            timeout=TIMEOUT_SECONDS, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"pylint could not run: {exc}", file=sys.stderr)
        return 1
    findings = [line for line in result.stdout.splitlines()
                if line.strip() and not line.startswith("*****")]
    if result.returncode == 0 or not findings:
        return 0
    shown = findings[:MAX_LINES]
    more = len(findings) - len(shown)
    print("pylint findings (lint gate is 10.00/10):", file=sys.stderr)
    print("\n".join(shown), file=sys.stderr)
    if more:
        print(f"... and {more} more", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
