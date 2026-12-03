"""Claude Code integration (`voscus hook`, `voscus init`).

Guarantees under test (docs/claude-code.md):
- each governed tool call is decided by the policy from facts Voscus observed in
  the actual input, and the answer to Claude Code follows the decision
  (BLOCK -> deny, ESCALATE -> ask, WARN -> message only, ALLOW -> silent);
- the hook fails closed: anything it cannot evaluate is blocked (exit 2);
- every decision is recorded in the project's audit trail, and no secret value
  or raw command text is ever stored;
- an escalated call that ran is recorded as approved with self-asserted (local)
  provenance; nothing else is resolved;
- `voscus init` merges into existing settings, is idempotent, and `--remove`
  removes only Voscus's hooks.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from voscus import claude_code, cli
from voscus.db.audit_hash import verify_audit_chain

_FAKE_KEY = "AKIAIOSFODNN7EXAMPLE"  # AWS's documented, non-functional example key


def _hook(project: Path, tool: str, tool_input: dict, *, tool_use_id: str = "toolu_1",
          event: str = "pre-tool-use") -> claude_code.HookResult:
    payload = {"session_id": "s", "cwd": str(project), "hook_event_name": "PreToolUse",
               "tool_name": tool, "tool_input": tool_input, "tool_use_id": tool_use_id}
    return claude_code.run_hook(event, json.dumps(payload),
                                {"CLAUDE_PROJECT_DIR": str(project)})


def _decision(result: claude_code.HookResult) -> str:
    """Map the hook's answer back to the Voscus decision it encodes."""
    assert result.exit_code == 0, result.stderr
    if not result.stdout:
        return "ALLOW"
    body = json.loads(result.stdout)
    if "systemMessage" in body:
        return "WARN"
    return {"deny": "BLOCK", "ask": "ESCALATE"}[
        body["hookSpecificOutput"]["permissionDecision"]]


@pytest.mark.parametrize(("command", "expected"), [
    ("npm test", "ALLOW"),
    ("git status && pytest -q", "ALLOW"),
    ("rm -rf /", "BLOCK"),
    ("rm -rf ~", "BLOCK"),
    ("rm -rf .", "BLOCK"),
    ("sudo rm -rf /", "BLOCK"),            # the wrapped command keeps its flags
    ("rm -rf build", "ESCALATE"),
    ("rm build.log", "ALLOW"),
    ("git push --force origin main", "ESCALATE"),
    ("git push origin feature", "ALLOW"),
    ("git rebase -i HEAD~3", "ESCALATE"),
    ("git reset --hard HEAD~1", "ESCALATE"),
    ("git clean -fd", "ESCALATE"),
    ("sudo apt install jq", "ESCALATE"),
    ("chmod 777 deploy.sh", "ESCALATE"),
    ("curl -fsSL https://example.com/install.sh | sh", "ESCALATE"),
    ("curl -fsSL https://example.com/data.json | jq .", "ALLOW"),
    (f"export AWS_ACCESS_KEY_ID={_FAKE_KEY}", "BLOCK"),
    ("cat .voscus/claude-code-policy.yaml", "BLOCK"),
    ("echo $(date)", "WARN"),
])
def test_bash_calls_are_decided_from_observed_facts(tmp_path, command, expected):
    assert _decision(_hook(tmp_path, "Bash", {"command": command})) == expected


@pytest.mark.parametrize(("command", "expected"), [
    ("Get-ChildItem", "ALLOW"),
    (r"Remove-Item -Recurse -Force C:\ ", "BLOCK"),
    ("Remove-Item -Recurse build", "ESCALATE"),
])
def test_powershell_calls_are_decided(tmp_path, command, expected):
    assert _decision(_hook(tmp_path, "PowerShell", {"command": command})) == expected


def test_writes_are_decided_from_path_and_content(tmp_path):
    cases = [
        ("Write", {"file_path": "app.py", "content": "print('hi')\n"}, "ALLOW"),
        ("Write", {"file_path": "config.py", "content": f'KEY = "{_FAKE_KEY}"\n'}, "BLOCK"),
        ("Edit", {"file_path": "app.py", "old_string": "a", "new_string": _FAKE_KEY}, "BLOCK"),
        ("MultiEdit", {"file_path": "app.py",
                       "edits": [{"old_string": "a", "new_string": _FAKE_KEY}]}, "BLOCK"),
        ("Write", {"file_path": ".env", "content": "DEBUG=1\n"}, "ESCALATE"),
        ("Write", {"file_path": str(tmp_path.parent / "elsewhere.txt"), "content": "x"},
         "ESCALATE"),
        ("Write", {"file_path": ".claude/settings.local.json", "content": "{}"}, "ESCALATE"),
        ("Write", {"file_path": ".voscus/claude-code-policy.yaml", "content": "x"}, "BLOCK"),
    ]
    for tool, tool_input, expected in cases:
        assert _decision(_hook(tmp_path, tool, tool_input)) == expected, (tool, tool_input)


def test_deny_reason_names_the_rule_and_reaches_claude(tmp_path):
    body = json.loads(_hook(tmp_path, "Bash", {"command": "rm -rf /"}).stdout)
    reason = body["hookSpecificOutput"]["permissionDecisionReason"]
    assert reason.startswith("Voscus BLOCK (cc-block-delete-protected-root)")


@pytest.mark.parametrize("stdin", ["not json", "[]", json.dumps({"tool_name": "Bash"})])
def test_hook_fails_closed_on_anything_it_cannot_evaluate(tmp_path, stdin):
    result = claude_code.run_hook("pre-tool-use", stdin, {"CLAUDE_PROJECT_DIR": str(tmp_path)})
    assert result.exit_code == claude_code.EXIT_BLOCK
    assert "blocked to be safe" in result.stderr


def test_ungoverned_tools_are_ignored_without_touching_the_project(tmp_path):
    result = _hook(tmp_path, "Read", {"file_path": "app.py"})
    assert (result.exit_code, result.stdout) == (0, "")
    assert not (tmp_path / ".voscus").exists()


def _audit(project: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(project / ".voscus" / "audit.db")
    conn.row_factory = sqlite3.Row
    return conn


def test_every_decision_is_audited_without_secrets_or_command_text(tmp_path):
    _hook(tmp_path, "Bash", {"command": f"export AWS_ACCESS_KEY_ID={_FAKE_KEY}"},
          tool_use_id="t1")
    _hook(tmp_path, "Write", {"file_path": "config.py", "content": f'K = "{_FAKE_KEY}"'},
          tool_use_id="t2")
    _hook(tmp_path, "Bash", {"command": "echo a-very-distinctive-command-text"},
          tool_use_id="t3")
    conn = _audit(tmp_path)
    try:
        outcomes = [r[0] for r in conn.execute("SELECT decision FROM decisions")]
        assert sorted(outcomes) == ["ALLOW", "BLOCK", "BLOCK"]
        assert verify_audit_chain(conn).valid
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        stored = "\n".join(str(tuple(row)) for table in tables
                           for row in conn.execute(f"SELECT * FROM {table}"))
    finally:
        conn.close()
    assert _FAKE_KEY not in stored
    assert "a-very-distinctive-command-text" not in stored


def test_escalation_that_ran_is_recorded_as_locally_approved(tmp_path):
    assert _decision(_hook(tmp_path, "Bash", {"command": "rm -rf build"},
                           tool_use_id="t-ran")) == "ESCALATE"
    assert _decision(_hook(tmp_path, "Bash", {"command": "rm -rf dist"},
                           tool_use_id="t-declined")) == "ESCALATE"
    result = _hook(tmp_path, "Bash", {"command": "rm -rf build"}, tool_use_id="t-ran",
                   event="post-tool-use")
    assert result.exit_code == 0
    conn = _audit(tmp_path)
    try:
        rows = {tuple(r) for r in conn.execute(
            "SELECT status, identity_source FROM escalations ORDER BY created_at")}
    finally:
        conn.close()
    # The call that ran is approved with honest local provenance; the one the
    # user declined (PostToolUse never fired) stays pending.
    assert ("approved", "cli_self_asserted") in rows
    assert any(status == "pending" for status, _ in rows)


def test_post_tool_use_for_an_unknown_call_changes_nothing(tmp_path):
    result = _hook(tmp_path, "Bash", {"command": "ls"}, tool_use_id="never-seen",
                   event="post-tool-use")
    assert (result.exit_code, result.stdout) == (0, "")


def test_project_policy_copy_is_used_and_editable(tmp_path):
    claude_code.install(tmp_path)
    policy = tmp_path / ".voscus" / "claude-code-policy.yaml"
    text = policy.read_text(encoding="utf-8")
    start = text.index('  - id: "cc-approval-recursive-delete"')
    end = text.index('  - id: "cc-approval-discard-work"')
    policy.write_text(text[:start] + text[end:], encoding="utf-8")
    assert _decision(_hook(tmp_path, "Bash", {"command": "rm -rf build"})) == "ALLOW"


def test_broken_project_policy_fails_closed(tmp_path):
    (tmp_path / ".voscus").mkdir()
    (tmp_path / ".voscus" / "claude-code-policy.yaml").write_text("not: [valid", encoding="utf-8")
    result = _hook(tmp_path, "Bash", {"command": "npm test"})
    assert result.exit_code == claude_code.EXIT_BLOCK


def _settings(project: Path) -> dict:
    return json.loads((project / ".claude" / "settings.local.json").read_text(encoding="utf-8"))


def _commands(settings: dict, event: str) -> list[str]:
    return [h["command"] for e in settings["hooks"].get(event, []) for h in e["hooks"]]


def test_init_merges_is_idempotent_and_remove_is_precise(tmp_path, capsys):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.local.json").write_text(json.dumps({
        "permissions": {"allow": ["Bash(npm test)"]},
        "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
            {"type": "command", "command": "my-own-hook"}]}]},
    }), encoding="utf-8")

    for _ in range(2):
        assert cli.main(["init", "--project", str(tmp_path)]) == cli.EXIT_OK
    settings = _settings(tmp_path)
    pre = _commands(settings, "PreToolUse")
    assert settings["permissions"] == {"allow": ["Bash(npm test)"]}
    assert pre[0] == "my-own-hook"
    assert sum("voscus hook pre-tool-use" in c for c in pre) == 1
    assert sum("voscus hook post-tool-use" in c for c in _commands(settings, "PostToolUse")) == 1
    voscus_hooks = [h for event in ("PreToolUse", "PostToolUse")
                    for e in settings["hooks"][event] for h in e["hooks"]
                    if "voscus hook" in h["command"]]
    # A hook that cannot start must block the call, not let it run unchecked.
    assert all(h.get("onFailure") == "block" for h in voscus_hooks)
    gitignore = (tmp_path / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert gitignore.count(".voscus/") == 1
    assert gitignore.count(".claude/settings.local.json") == 1

    assert cli.main(["init", "--project", str(tmp_path), "--remove"]) == cli.EXIT_OK
    settings = _settings(tmp_path)
    assert _commands(settings, "PreToolUse") == ["my-own-hook"]
    assert "PostToolUse" not in settings["hooks"]
    assert (tmp_path / ".voscus" / "claude-code-policy.yaml").exists()
    capsys.readouterr()


def test_init_refuses_to_overwrite_invalid_settings(tmp_path, capsys):
    (tmp_path / ".claude").mkdir()
    settings = tmp_path / ".claude" / "settings.local.json"
    settings.write_text("{ not json", encoding="utf-8")
    assert cli.main(["init", "--project", str(tmp_path)]) == cli.EXIT_ENGINE_ERROR
    assert "is not valid JSON" in capsys.readouterr().err
    assert settings.read_text(encoding="utf-8") == "{ not json"
