"""Tests for the subagent Bash hook and the review routing script."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from review_scope import route  # noqa: E402  pylint: disable=wrong-import-position,import-error


def _hook(command: str, mode: str) -> int:
    return subprocess.run(
        [sys.executable, str(ROOT / ".claude/hooks/agent_bash.py"), mode],
        input=json.dumps({"tool_input": {"command": command}}),
        text=True, capture_output=True, check=False).returncode


@pytest.mark.parametrize("command,mode", [
    ("git diff --cached -- src/a.py", "git"), ("git show HEAD", "git"),
    ("git status --porcelain --untracked-files=all", "test"),
    ("python -m pytest tests/test_a.py -q --no-header", "test"),
    ("python -m pylint src/a.py", "test"),
])
def test_allows(command, mode):
    assert _hook(command, mode) == 0


@pytest.mark.parametrize("command,mode", [
    ("rm -rf .", "git"), ("git push origin master", "git"), ("git -C . diff", "git"),
    ("git diff; rm x", "git"), ("git diff > x", "git"), ("git diff $(id)", "git"),
    ("git diff --output=x", "git"), ("git diff --outp=x", "git"),
    ("git diff --no-index a b", "git"), ("python -m pytest t.py", "git"),
    ("python -c 'print(1)'", "test"), ("python -m pip install x", "test"),
    ("git diff 'unclosed", "git"), ("", "test"),
])
def test_blocks(command, mode):
    assert _hook(command, mode) == 2


@pytest.mark.parametrize("paths,expected", [
    (["docs/a.md", "README.md"], (False, False)),
    (["tests/test_a.py"], (True, False)),
    (["src/voscus/engine/x.py"], (True, True)),
    ([".claude/agents/a.md"], (True, True)),
    (["CLAUDE.md"], (True, True)),
    (["pyproject.toml"], (True, True)),
    (["newdir/x.py", "docs/a.md"], (True, True)),
])
def test_route(paths, expected):
    assert route(paths) == expected
