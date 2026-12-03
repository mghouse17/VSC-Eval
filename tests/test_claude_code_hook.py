"""Decision table for the Claude Code PreToolUse adapter.

Each row is a realistic tool call and the verdict a person would expect. The
negative rows are the point: every guard must be shown to fire, and every failure
path must ask rather than stay silent (Claude Code runs the tool when a hook
crashes, so silence is fail-open).
"""
import io
import json
from pathlib import Path

import pytest

from voscus.integrations.claude_code import decide, run
from voscus.integrations.claude_code import hook as hook_module
from voscus.integrations.claude_code.protocol import (
    HookResponse,
    Verdict,
    render_response,
)

_FAKE_KEY = "AIza" + "B" * 35  # shaped like a Google API key; not a real credential


def _event(tool, tool_input, cwd):
    return json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool,
                       "tool_input": tool_input, "cwd": str(cwd), "session_id": "s1"})


@pytest.fixture(name="ws")
def _ws(tmp_path):
    (tmp_path / "app.py").write_text("print('hi')\n")
    (tmp_path / "sub").mkdir()
    return tmp_path


@pytest.mark.parametrize("tool,tool_input,verdict", [
    ("Write", {"file_path": "new.txt", "content": "hello\n"}, Verdict.WARN),
    ("Write", {"file_path": "deep/er/new.txt", "content": "hello\n"}, Verdict.WARN),
    ("Write", {"file_path": "app.py", "content": "print('changed')\n"}, Verdict.WARN),
    ("Edit", {"file_path": "app.py", "old_string": "hi", "new_string": "bye"}, Verdict.WARN),
    ("MultiEdit", {"file_path": "app.py", "edits": [
        {"old_string": "hi", "new_string": "a"}, {"old_string": "a", "new_string": "b"}]},
     Verdict.WARN),
    ("Read", {"file_path": "app.py"}, Verdict.WARN),
    ("Read", {"file_path": "missing.txt"}, Verdict.ALLOW),
    ("WebFetch", {"url": "https://example.com"}, Verdict.ALLOW),
])
def test_ordinary_work_is_not_interrupted(ws, tool, tool_input, verdict):
    assert decide(_event(tool, tool_input, ws)).verdict is verdict


@pytest.mark.parametrize("tool,tool_input,verdict", [
    ("Write", {"file_path": "k.txt", "content": f"key={_FAKE_KEY}\n"}, Verdict.DENY),
    ("Edit", {"file_path": "app.py", "old_string": "hi", "new_string": _FAKE_KEY}, Verdict.DENY),
    ("MultiEdit", {"file_path": "app.py", "edits": [
        {"old_string": "hi", "new_string": "x"},
        {"old_string": "x", "new_string": _FAKE_KEY}]}, Verdict.DENY),
    ("Write", {"file_path": ".git/config", "content": "x"}, Verdict.DENY),
    ("Write", {"file_path": ".voscus/voscus.db", "content": "x"}, Verdict.DENY),
    ("Write", {"file_path": ".env", "content": "A=1\n"}, Verdict.ASK),
    ("Write", {"file_path": "/tmp/voscus-outside-the-workspace.txt", "content": "x"}, Verdict.ASK),
    ("Read", {"file_path": ".env"}, Verdict.ASK),
])
def test_guards_fire(ws, tool, tool_input, verdict):
    (ws / ".env").write_text("A=1\n")
    assert decide(_event(tool, tool_input, ws)).verdict is verdict


def test_symlink_out_of_the_workspace_is_denied(ws, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside") / "target.txt"
    outside.write_text("x")
    (ws / "link.txt").symlink_to(outside)
    response = decide(_event("Write", {"file_path": "link.txt", "content": "y"}, ws))
    assert response.verdict is Verdict.DENY


def test_the_secret_value_never_reaches_the_reason(ws):
    response = decide(_event("Write", {"file_path": "k.txt", "content": _FAKE_KEY}, ws))
    assert _FAKE_KEY not in response.reason and _FAKE_KEY not in render_response(response)


@pytest.mark.parametrize("raw", [
    "", "not json", "[]", "{}",
    json.dumps({"tool_name": "Write", "cwd": "/tmp"}),                     # no tool_input
    json.dumps({"tool_name": "Write", "tool_input": {}}),                  # no cwd
    json.dumps({"tool_name": "", "tool_input": {}, "cwd": "/tmp"}),
    json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Write",
                "tool_input": {}, "cwd": "/tmp"}),
])
def test_malformed_input_asks(raw):
    assert decide(raw).verdict is Verdict.ASK


def test_a_broken_policy_override_asks_and_is_not_replaced_by_the_bundled_one(ws, monkeypatch):
    monkeypatch.setenv("VOSCUS_CLAUDE_CODE_POLICY", str(ws / "missing.yaml"))
    assert decide(_event("Write", {"file_path": "n.txt", "content": "x"}, ws)).verdict is Verdict.ASK


def test_a_file_tool_with_no_path_asks(ws):
    assert decide(_event("Write", {"content": "x"}, ws)).verdict is Verdict.ASK


def test_an_internal_error_asks_instead_of_escaping(ws, monkeypatch):
    def boom(*_args):
        raise RuntimeError("secret-looking detail must not leak")
    monkeypatch.setattr(hook_module, "evaluate_file_tool", boom)
    response = decide(_event("Write", {"file_path": "n.txt", "content": "x"}, ws))
    assert response.verdict is Verdict.ASK and "leak" not in response.reason


@pytest.mark.parametrize("verdict,expected_output", [
    (Verdict.ALLOW, False), (Verdict.WARN, False), (Verdict.ASK, True), (Verdict.DENY, True),
])
def test_only_ask_and_deny_produce_output(verdict, expected_output):
    assert bool(render_response(HookResponse(verdict, "why"))) is expected_output


def test_output_shape_and_single_line_reason():
    body = json.loads(render_response(HookResponse(Verdict.DENY, "line one\nline two " + "x" * 900)))
    specific = body["hookSpecificOutput"]
    assert specific["hookEventName"] == "PreToolUse"
    assert specific["permissionDecision"] == "deny"
    assert "\n" not in specific["permissionDecisionReason"]
    assert len(specific["permissionDecisionReason"]) < 600


def test_run_writes_the_answer_and_exits_zero(ws):
    out = io.StringIO()
    code = run(io.StringIO(_event("Write", {"file_path": "k.txt", "content": _FAKE_KEY}, ws)), out)
    assert code == 0 and json.loads(out.getvalue())["hookSpecificOutput"][
        "permissionDecision"] == "deny"


def test_run_blocks_if_the_answer_cannot_be_produced(monkeypatch, capsys):
    monkeypatch.setattr(hook_module, "decide", lambda _raw: (_ for _ in ()).throw(OSError("x")))
    assert run(io.StringIO("{}"), io.StringIO()) == 2
    assert "failed closed" in capsys.readouterr().err


def test_the_bundled_policy_matches_the_one_in_policies():
    root = Path(__file__).resolve().parents[1]
    assert (root / "policies/claude_code.yaml").read_bytes() == (
        root / "src/voscus/bundled_policies/claude_code.yaml").read_bytes()
