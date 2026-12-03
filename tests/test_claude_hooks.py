"""The repository's agent guardrails (.claude/hooks) decide what they claim to."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HOOKS = ROOT / ".claude" / "hooks"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, HOOKS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


guard = _load("pre_tool_use")
lint = _load("post_edit_lint")


def _kind(result):
    return None if result is None else result["hookSpecificOutput"]["permissionDecision"]


@pytest.mark.parametrize(("command", "expected"), [
    ("git push --force origin feature", "deny"),
    ("git push -f origin feature", "deny"),
    ("git push origin +feature", "deny"),
    ("git commit --no-verify -m x", "deny"),
    ("git push --force-with-lease origin feature", "ask"),
    ("git push origin master", "ask"),
    ("git push origin feature:main", "ask"),
    ("git push -u origin feat/hook", None),
    ("git reset --hard HEAD~1", "ask"),
    ("git clean -fd", "ask"),
    ("git checkout -- .", "ask"),
    ("git status && git diff", None),
    ("python -m pytest -q", "ask"),
    ("pytest", "ask"),
    ("python -m pytest tests -q", "ask"),
    ("timeout 600 python3 -m pytest -m integration", "ask"),
    ("python -m pytest tests/test_observer_unit.py -q", None),
    ("PYTHONPATH=src python -m pytest tests/sdk/test_client.py::test_x", None),
    ("python -m pytest tests/sdk -q", "ask"),
    ("python -m pytest tests/test_a.py tests/sdk/", "ask"),
    ("python -m pylint src/", "ask"),
    ("python -m pylint src/voscus/engine", "ask"),
    ("python -m pylint src/voscus/engine/risk_engine.py", None),
    ("python -m benchmarks.replay_harness --actions 1000", "ask"),
    ("grep -rn pytest docs/testing.md", None),
    ("scripts/quality.cmd", "ask"),
    ("cat .env", "deny"),
    ("cat .env.production", "deny"),
    ("cat .env.example", None),
    ("cp deploy/server.pem /tmp/x", "deny"),
    ("rm -rf src/voscus/engine", "ask"),
    ("rm -rf /tmp/scratch", None),
    ("rm build.log", None),
])
def test_bash_decisions(command, expected):
    assert _kind(guard.check_bash(command)) == expected


@pytest.mark.parametrize(("tool", "path", "expected"), [
    ("Edit", "src/voscus/db/migrations/001_initial.sql", "deny"),
    ("Write", "src/voscus/db/migrations/999_future_change.sql", None),
    ("Edit", "policies/default.yaml", "ask"),
    ("Edit", ".github/workflows/ci.yml", "ask"),
    ("Edit", "config/phase1_action_surface.yaml", "ask"),
    ("Edit", "Dockerfile.agent", "ask"),
    ("Read", ".env", "deny"),
    ("Write", "secrets/prod.key", "deny"),
    ("Read", "policies/default.yaml", None),
    ("Edit", "src/voscus/engine/risk_engine.py", None),
    ("Edit", ".env.example", None),
])
def test_file_decisions(tool, path, expected):
    assert _kind(guard.check_file(tool, path, ROOT)) == expected


def test_hook_speaks_the_claude_code_protocol():
    payload = {"tool_name": "Bash", "tool_input": {"command": "git push --force"},
               "cwd": str(ROOT)}
    done = subprocess.run([sys.executable, str(HOOKS / "pre_tool_use.py")],
                          input=json.dumps(payload), capture_output=True, text=True,
                          check=False)
    assert done.returncode == 0
    output = json.loads(done.stdout)["hookSpecificOutput"]
    assert output["hookEventName"] == "PreToolUse"
    assert output["permissionDecision"] == "deny"


def test_malformed_input_fails_open_without_blocking():
    done = subprocess.run([sys.executable, str(HOOKS / "pre_tool_use.py")],
                          input="not json", capture_output=True, text=True, check=False)
    assert done.returncode == 1 and done.stdout == ""


def test_lint_hook_only_targets_python_under_src():
    assert lint.lint_target("src/voscus/config.py", ROOT) is not None
    assert lint.lint_target("tests/test_app.py", ROOT) is None
    assert lint.lint_target("README.md", ROOT) is None
    assert lint.lint_target("/etc/hosts.py", ROOT) is None
