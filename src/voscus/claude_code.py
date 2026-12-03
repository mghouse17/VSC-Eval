"""Claude Code integration: `voscus hook` and `voscus init`.

Claude Code runs `voscus hook pre-tool-use` before every Bash, PowerShell, Write,
Edit, MultiEdit, NotebookEdit and MCP (``mcp__<server>__<tool>``) call. The hook
turns the call into a canonical Action with facts Voscus observed in the actual
input (never Claude's claims),
lets the policy engine decide, records the decision in the project's local
tamper-evident audit trail, and answers Claude Code:

    BLOCK    -> "deny", with the reason shown to Claude
    ESCALATE -> "ask", with the reason shown to you in the permission prompt
    WARN     -> no decision (normal flow) plus a visible message
    ALLOW    -> nothing: Claude Code's own permission rules apply unchanged

Voscus therefore only ever adds safety to a session; it never removes a prompt.

Fail closed: if the hook cannot evaluate a call for any reason, it exits 2,
which Claude Code treats as a block. Secret values are never stored or echoed:
a shell command is recorded only as a digest.

`voscus hook post-tool-use` closes the loop for escalations: PostToolUse fires
only when a tool actually ran, so an escalated call that ran was approved by the
user in Claude Code's prompt. That approval is recorded as `cli_self_asserted`,
which is honest about its provenance and can never authorize a server-side
execution.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import shlex
import shutil
import sys
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from voscus.db.service import DatabaseService
from voscus.db.store import connect_db, initialize_db
from voscus.engine.action_schema import (
    Action,
    ActionContext,
    ActionPermissions,
    ActionReversibility,
)
from voscus.engine.connector_observation import ConnectorObservation
from voscus.engine.orchestrator import EvaluationResult, evaluate_action
from voscus.engine.policy_engine import load_policy_file
from voscus.engine.provenance import CONNECTOR_OBSERVED
from voscus.observers.content_scan import scan_text
from voscus.observers.models import ObserverLimits
from voscus.observers.sensitive_paths import classify_paths
from voscus.observers.shell_analysis import analyze_command

__all__ = ["HookResult", "ToolFacts", "is_governed", "observe", "run_hook", "install",
           "uninstall"]

SHELL_TOOLS = frozenset({"Bash", "PowerShell"})
WRITE_TOOLS = frozenset({"Write", "Edit", "MultiEdit", "NotebookEdit"})
GOVERNED_TOOLS = SHELL_TOOLS | WRITE_TOOLS
MCP_PREFIX = "mcp__"
# Two matchers: an exact tool list, and a regex for every MCP tool. Kept apart
# because one regex would also match look-alikes such as "TodoWrite".
HOOK_MATCHERS = ("Bash|PowerShell|Write|Edit|MultiEdit|NotebookEdit", "mcp__.*")

STATE_DIR = ".voscus"
POLICY_FILE = "claude-code-policy.yaml"
AUDIT_DB = "audit.db"
PENDING_FILE = "pending-approvals.json"
_BUNDLED_POLICY = Path(__file__).parent / "bundled_policies" / "claude_code.yaml"
_AGENT_ID = "claude-code"
_LOCAL_REVIEWER = "claude-code-user"
_HOOK_MARKER = "voscus hook"
_LIMITS = ObserverLimits()

# MCP tools are classified by the verbs in their name. High impact asks you;
# other writes are noted; reads and anything unclassified fall through to
# Claude Code's own permission rules (which prompt for MCP tools by default).
_MCP_HIGH_IMPACT = frozenset({
    "merge", "push", "deploy", "delete", "remove", "drop", "destroy", "publish", "release",
    "revoke", "grant", "transfer", "terminate", "force", "reset", "purge", "wipe", "truncate",
    "rotate", "kill", "uninstall", "approve", "close", "archive", "disable",
})
_MCP_WRITES = frozenset({
    "create", "update", "write", "edit", "send", "post", "put", "patch", "set", "add",
    "insert", "upload", "commit", "comment", "reply", "assign", "invite", "rename", "move",
    "modify", "apply", "trigger", "dispatch", "run", "execute", "exec", "start", "stop",
    "restart", "fork", "enable", "schedule", "submit", "save", "replace", "upsert", "label",
    "tag", "lock", "unlock", "subscribe", "navigate", "click", "type", "fill", "press",
    "select", "evaluate", "upgrade", "install", "migrate",
})

EXIT_OK = 0
EXIT_BLOCK = 2  # Claude Code treats exit 2 from PreToolUse as "block this call"

_SEPARATORS = frozenset({";", "&&", "||", "&", "|", "\n"})
_DELETE_COMMANDS = frozenset({"rm", "remove-item", "ri", "del", "erase", "rd", "rmdir"})
_DOWNLOADERS = frozenset({"curl", "wget", "iwr", "invoke-webrequest", "irm",
                          "invoke-restmethod"})
_INTERPRETERS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "python", "python3",
                           "perl", "ruby", "node", "pwsh", "powershell", "iex",
                           "invoke-expression"})
_PROTECTED_TARGETS = frozenset({"/", "/*", "~", "~/", "~/*", "$home", "${home}", ".", "./",
                                "./*", "*", "..", "../", "$env:userprofile", "%userprofile%"})
_DRIVE_ROOT = re.compile(r"^[a-z]:[\\/]?\*?$", re.IGNORECASE)


class HookError(RuntimeError):
    """The hook could not evaluate a call; it is blocked (fail closed)."""


# ---------------------------------------------------------------------------
# Facts
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ToolFacts:  # pylint: disable=too-many-instance-attributes  # one flag per policy fact
    """What Voscus observed in a tool call. Facts only: the policy decides."""

    secret_detected: bool = False
    deletes_protected_root: bool = False
    voscus_state_touched: bool = False
    recursive_delete: bool = False
    discards_work: bool = False
    force_push: bool = False
    history_rewrite: bool = False
    privilege: bool = False
    pipe_to_shell: bool = False
    outside_project: bool = False
    sensitive_path: bool = False
    agent_settings_touched: bool = False
    shell_unparsed: bool = False
    mcp_high_impact: bool = False
    mcp_writes: bool = False

    @property
    def irreversible(self) -> bool:
        return (self.deletes_protected_root or self.recursive_delete or self.discards_work
                or self.force_push or self.history_rewrite or self.mcp_high_impact)


def _basename(token: str) -> str:
    base = posixpath.basename(token.replace("\\", "/")).lower()
    for suffix in (".exe", ".cmd", ".bat", ".ps1"):
        if base.endswith(suffix):
            return base[: -len(suffix)]
    return base


def _tokenize(command: str, *, powershell: bool) -> tuple[list[str], bool]:
    """Split shell text into tokens and operators. Returns (tokens, fully_parsed)."""
    unparsed = any(marker in command for marker in ("$(", "`", "<<", "<(", ">("))
    lexer = shlex.shlex(command, posix=not powershell, punctuation_chars=";&|<>")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        return list(lexer), not unparsed
    except ValueError:  # unbalanced quotes and the like
        return command.split(), False


def _segments(tokens: list[str]) -> list[tuple[list[str], str]]:
    """Simple commands with the operator that FOLLOWS each one."""
    segments: list[tuple[list[str], str]] = []
    current: list[str] = []
    for token in tokens:
        if token in _SEPARATORS:
            segments.append((current, token))
            current = []
        else:
            current.append(token)
    segments.append((current, ""))
    return [(words, op) for words, op in segments if words]


def _strip_prefixes(words: list[str]) -> tuple[list[str], bool]:
    """Drop leading VAR=value assignments and privilege wrappers."""
    privileged = False
    while words:
        head = words[0]
        if "=" in head and not head.startswith("-") and head.split("=", 1)[0].isidentifier():
            words = words[1:]
        elif _basename(head) in {"sudo", "doas", "runas"}:
            privileged = True
            words = words[1:]
            # Only the wrapper's own options; the wrapped command keeps its flags.
            while words and words[0].startswith("-"):
                takes_value = words[0] in {"-u", "-g", "--user", "--group"}
                words = words[2:] if takes_value else words[1:]
        else:
            break
    return words, privileged


def _command_name(words: list[str]) -> str:
    stripped, _ = _strip_prefixes(words)
    return _basename(stripped[0]) if stripped else ""


def _is_protected_target(target: str, project_dir: Path) -> bool:
    lowered = target.strip("'\"").lower().rstrip()
    if lowered in _PROTECTED_TARGETS or _DRIVE_ROOT.match(lowered):
        return True
    try:
        resolved = Path(target.strip("'\"")).expanduser().resolve()
    except (OSError, RuntimeError, ValueError):
        return False
    return resolved in {project_dir.resolve(), Path.home().resolve(), Path(resolved.anchor)}


def _observe_delete(name: str, args: list[str], project_dir: Path) -> dict[str, bool]:
    flags = [a for a in args if a.startswith("-")]
    if name == "rm":
        recursive = any(f == "--recursive" or (not f.startswith("--") and "r" in f.lower())
                        for f in flags)
    else:  # PowerShell / cmd deletes
        recursive = any(f.lower() in {"-recurse", "-r", "/s"} for f in flags) or "/s" in args
    if not recursive:
        return {}
    targets = [a for a in args if not a.startswith("-") and a != "/s"]
    if any(_is_protected_target(t, project_dir) for t in targets):
        return {"deletes_protected_root": True}
    return {"recursive_delete": True}


def _observe_git(args: list[str]) -> dict[str, bool]:
    analysis = analyze_command("git", args)
    lowered = [a.lower() for a in args]
    subcommand = next((a for a in lowered if not a.startswith("-")), "")
    discards = ((subcommand == "reset" and "--hard" in lowered)
                or (subcommand == "clean" and any(
                    a == "--force" or (a.startswith("-") and not a.startswith("--") and "f" in a)
                    for a in lowered)))
    return {"force_push": analysis.force_push, "history_rewrite": analysis.history_rewrite,
            "discards_work": discards}


def _observe_shell(command: str, project_dir: Path, *, powershell: bool) -> ToolFacts:
    tokens, parsed = _tokenize(command, powershell=powershell)
    facts: dict[str, bool] = {
        "secret_detected": scan_text(command, _LIMITS).secret_detected,
        "shell_unparsed": not parsed,
    }
    lowered_text = command.replace("\\", "/").lower()
    facts["voscus_state_touched"] = STATE_DIR in lowered_text
    facts["agent_settings_touched"] = ".claude/settings" in lowered_text
    segments = _segments(tokens)
    for index, (words, operator) in enumerate(segments):
        piped_into = (segments[index + 1][0]
                      if operator == "|" and index + 1 < len(segments) else None)
        for key, value in _observe_segment(words, piped_into, project_dir).items():
            facts[key] = facts.get(key, False) or value
    return ToolFacts(**facts)


def _observe_segment(raw_words: list[str], piped_into: list[str] | None,
                     project_dir: Path) -> dict[str, bool]:
    """Facts for one simple command; ``piped_into`` is the command it pipes to."""
    words, privileged = _strip_prefixes(raw_words)
    found: dict[str, bool] = {"privilege": privileged}
    if not words:
        return found
    name, args = _basename(words[0]), words[1:]
    if name in _DELETE_COMMANDS:
        found.update(_observe_delete(name, args, project_dir))
    if name == "git":
        found.update(_observe_git(args))
    if analyze_command(name, args).permission_signal:
        found["privilege"] = True
    if (name in _DOWNLOADERS and piped_into is not None
            and _command_name(piped_into) in _INTERPRETERS):
        found["pipe_to_shell"] = True
    return found


def _written_text(tool_name: str, tool_input: dict[str, Any]) -> str:
    if tool_name == "Write":
        return str(tool_input.get("content") or "")
    if tool_name == "Edit":
        return str(tool_input.get("new_string") or "")
    if tool_name == "MultiEdit":
        return "\n".join(str(e.get("new_string") or "") for e in tool_input.get("edits") or []
                         if isinstance(e, dict))
    return str(tool_input.get("new_source") or "")  # NotebookEdit


def _target_path(tool_name: str, tool_input: dict[str, Any]) -> str:
    key = "notebook_path" if tool_name == "NotebookEdit" else "file_path"
    path = tool_input.get(key)
    if not isinstance(path, str) or not path.strip():
        raise HookError(f"{tool_name} call has no {key}")
    return path


def _observe_write(tool_name: str, tool_input: dict[str, Any], cwd: Path,
                   project_dir: Path) -> tuple[ToolFacts, str]:
    raw = Path(_target_path(tool_name, tool_input)).expanduser()
    resolved = (raw if raw.is_absolute() else cwd / raw).resolve()
    project = project_dir.resolve()
    try:
        relative = PurePosixPath(resolved.relative_to(project).as_posix())
        outside = False
    except ValueError:
        relative, outside = PurePosixPath(resolved.as_posix()), True
    parts = {p.lower() for p in resolved.parts}
    facts = ToolFacts(
        secret_detected=scan_text(_written_text(tool_name, tool_input), _LIMITS).secret_detected,
        voscus_state_touched=STATE_DIR in parts,
        outside_project=outside,
        sensitive_path=bool(classify_paths([str(relative)])) if not outside else False,
        agent_settings_touched=(".claude" in parts
                                and resolved.name.lower() in {"settings.json",
                                                              "settings.local.json"}),
    )
    return facts, str(relative)


def _mcp_parts(tool_name: str) -> tuple[str, str]:
    """``mcp__<server>__<tool>`` -> (server, tool)."""
    _, _, rest = tool_name.partition(MCP_PREFIX)
    server, _, tool = rest.partition("__")
    return server, tool or server


def _verbs(name: str) -> set[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return {word for word in re.split(r"[^a-z0-9]+", spaced.lower()) if word}


def _observe_mcp(tool_name: str, tool_input: dict[str, Any]) -> tuple[ToolFacts, str]:
    server, tool = _mcp_parts(tool_name)
    verbs = _verbs(tool)
    high_impact = bool(verbs & _MCP_HIGH_IMPACT)
    arguments = json.dumps(tool_input, sort_keys=True, default=str)
    facts = ToolFacts(
        secret_detected=scan_text(arguments, _LIMITS).secret_detected,
        mcp_high_impact=high_impact,
        mcp_writes=not high_impact and bool(verbs & _MCP_WRITES),
    )
    return facts, f"{server}/{tool}"


def is_governed(tool_name: object) -> bool:
    return isinstance(tool_name, str) and (
        tool_name in GOVERNED_TOOLS or tool_name.startswith(MCP_PREFIX))


def observe(tool_name: str, tool_input: dict[str, Any], *, cwd: Path,
            project_dir: Path) -> tuple[ToolFacts, str]:
    """Derive facts from a governed tool call. Returns (facts, target description)."""
    if tool_name.startswith(MCP_PREFIX):
        return _observe_mcp(tool_name, tool_input)
    if tool_name in SHELL_TOOLS:
        command = tool_input.get("command")
        if not isinstance(command, str):
            raise HookError(f"{tool_name} call has no command")
        return (_observe_shell(command, project_dir, powershell=tool_name == "PowerShell"),
                tool_name.lower())
    return _observe_write(tool_name, tool_input, cwd, project_dir)


# ---------------------------------------------------------------------------
# Decision
# ---------------------------------------------------------------------------


def _build_action(tool_name: str, tool_input: dict[str, Any], tool_use_id: str,
                  facts: ToolFacts, target: str) -> tuple[Action, ConnectorObservation]:
    requested: dict[str, Any] = {"tool": tool_name, "tool_use_id": tool_use_id}
    if tool_name.startswith(MCP_PREFIX):
        # Never the arguments themselves: they may carry data or secrets.
        requested["mcp_tool"] = target
        requested["input_sha256"] = hashlib.sha256(json.dumps(
            tool_input, sort_keys=True, default=str).encode("utf-8")).hexdigest()
    elif tool_name in SHELL_TOOLS:
        # Never the command text itself: it may carry a secret.
        requested["command_sha256"] = hashlib.sha256(
            str(tool_input.get("command", "")).encode("utf-8")).hexdigest()
    else:
        requested["path"] = target
    irreversible = facts.irreversible
    action = Action(
        agent_id=_AGENT_ID,
        action_type="code_write",
        execution_scope="local",
        target_system="claude_code",
        target_resource=f"{tool_name.lower()}:{target}"[:256],
        context=ActionContext(goal=f"Claude Code {tool_name}", plan=None, environment="local"),
        permissions=ActionPermissions(roles=(), can_override=False, requires_approval=False),
        reversibility=ActionReversibility(is_reversible=not irreversible,
                                          difficulty="hard" if irreversible else "easy",
                                          time_estimate=None),
        payload={"event_source": "claude_code", "requested": requested,
                 "observed": asdict(facts)},
    )
    observation = ConnectorObservation(
        source="claude_code", environment="local", is_reversible=not irreversible,
        secrets_detected=facts.secret_detected, permission_escalation=facts.privilege,
        critical=True if facts.deletes_protected_root else None,
    )
    return action, observation


def _user_home() -> Path:
    return Path.home()


def _policy_path(project_dir: Path) -> Path:
    """The project's policy, else the user's, else the bundled default."""
    for candidate in (project_dir / STATE_DIR / POLICY_FILE,
                      _user_home() / STATE_DIR / POLICY_FILE):
        if candidate.is_file():
            return candidate
    return _BUNDLED_POLICY


def _ensure_state_dir(directory: Path) -> Path:
    """Create a .voscus directory that Git ignores on its own.

    With a user-wide install `voscus init` never runs in each project, so the
    directory keeps itself out of commits instead of relying on .gitignore.
    """
    state = directory / STATE_DIR
    state.mkdir(parents=True, exist_ok=True)
    marker = state / ".gitignore"
    if not marker.exists():
        marker.write_text("# Voscus policy and audit trail: local only.\n*\n", encoding="utf-8")
    return state


def _open_audit(project_dir: Path):
    state = _ensure_state_dir(project_dir)
    conn = connect_db(str(state / AUDIT_DB))
    initialize_db(conn)
    return conn


def _pending_path(project_dir: Path) -> Path:
    return project_dir / STATE_DIR / PENDING_FILE


def _load_pending(project_dir: Path) -> dict[str, str]:
    path = _pending_path(project_dir)
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def _save_pending(project_dir: Path, pending: dict[str, str]) -> None:
    _pending_path(project_dir).write_text(json.dumps(pending, indent=2), encoding="utf-8")


@dataclass(frozen=True)
class HookResult:
    """What the hook prints and how it exits."""

    exit_code: int
    stdout: str = ""
    stderr: str = ""


def _answer(evaluation: EvaluationResult) -> HookResult:
    result = evaluation.decision_result
    decision = result.decision.value
    rules = ", ".join(result.triggered_rules)
    reasons = " ".join(result.reasons) or result.explanation
    if decision == "BLOCK":
        return HookResult(EXIT_OK, json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny",
            "permissionDecisionReason": f"Voscus BLOCK ({rules}): {reasons}"}}))
    if decision == "ESCALATE":
        return HookResult(EXIT_OK, json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "ask",
            "permissionDecisionReason": f"Voscus asks you to review ({rules}): {reasons}"}}))
    if decision == "WARN":
        message = f"Voscus WARN ({rules}): {reasons}"
        return HookResult(EXIT_OK, json.dumps({"systemMessage": message}))
    return HookResult(EXIT_OK)


def _project_dir(payload: dict[str, Any], env: dict[str, str]) -> Path:
    root = env.get("CLAUDE_PROJECT_DIR") or payload.get("cwd")
    if not isinstance(root, str) or not root:
        raise HookError("no project directory (CLAUDE_PROJECT_DIR or cwd)")
    return Path(root)


def _pre_tool_use(payload: dict[str, Any], env: dict[str, str]) -> HookResult:
    tool_name = payload.get("tool_name")
    if not is_governed(tool_name):
        return HookResult(EXIT_OK)
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        raise HookError("tool_input is missing")
    project_dir = _project_dir(payload, env)
    cwd = Path(payload.get("cwd") or project_dir)
    tool_use_id = str(payload.get("tool_use_id") or "")
    facts, target = observe(tool_name, tool_input, cwd=cwd, project_dir=project_dir)
    action, observation = _build_action(tool_name, tool_input, tool_use_id, facts, target)
    evaluation = evaluate_action(action=action, policy_set=load_policy_file(
        str(_policy_path(project_dir))), observation=observation, facts_source=CONNECTOR_OBSERVED)
    conn = _open_audit(project_dir)
    try:
        _, _, escalation_id = DatabaseService(conn).persist_evaluation(action, evaluation)
    finally:
        conn.close()
    if escalation_id and tool_use_id:
        pending = _load_pending(project_dir)
        pending[tool_use_id] = escalation_id
        _save_pending(project_dir, pending)
    return _answer(evaluation)


def _post_tool_use(payload: dict[str, Any], env: dict[str, str]) -> HookResult:
    tool_use_id = str(payload.get("tool_use_id") or "")
    project_dir = _project_dir(payload, env)
    pending = _load_pending(project_dir)
    approval_id = pending.pop(tool_use_id, None) if tool_use_id else None
    if approval_id is None:
        return HookResult(EXIT_OK)
    conn = _open_audit(project_dir)
    try:
        DatabaseService(conn).resolve_approval(
            approval_id=approval_id, outcome="approved",
            reason="Approved in Claude Code's permission prompt; the tool ran.",
            reviewed_by=_LOCAL_REVIEWER, identity_source="cli_self_asserted",
        )
    finally:
        conn.close()
    _save_pending(project_dir, pending)
    return HookResult(EXIT_OK)


def run_hook(event: str, stdin_text: str, env: dict[str, str]) -> HookResult:
    """Handle one hook event. Never raises: a PreToolUse failure blocks the call."""
    try:
        payload = json.loads(stdin_text)
        if not isinstance(payload, dict):
            raise HookError("hook input is not a JSON object")
        if event == "pre-tool-use":
            return _pre_tool_use(payload, env)
        return _post_tool_use(payload, env)
    except Exception as exc:  # pylint: disable=broad-except  # fail closed, never crash open
        detail = str(exc) if isinstance(exc, HookError) else type(exc).__name__
        if event == "pre-tool-use":
            return HookResult(EXIT_BLOCK, stderr=(
                f"Voscus could not evaluate this action ({detail}), so it was blocked to be "
                "safe. Run `voscus init` again or check .voscus/ in your project."))
        return HookResult(EXIT_OK, stderr=f"Voscus could not record the outcome ({detail}).")


# ---------------------------------------------------------------------------
# Installation
# ---------------------------------------------------------------------------


def _hook_command(event: str) -> str:
    python = Path(sys.executable).as_posix()
    return f'"{python}" -m voscus hook {event}'


def _settings_path(project_dir: Path | None, user: bool) -> Path:
    if user:
        return _user_home() / ".claude" / "settings.json"
    assert project_dir is not None
    return project_dir / ".claude" / "settings.local.json"


def _read_settings(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8") or "{}")
    except json.JSONDecodeError as exc:
        raise HookError(f"{path} is not valid JSON; fix it and run `voscus init` again") from exc
    if not isinstance(data, dict):
        raise HookError(f"{path} does not contain a JSON object")
    return data


def _without_voscus(entries: list[Any]) -> list[Any]:
    kept = []
    for entry in entries:
        hooks = entry.get("hooks", []) if isinstance(entry, dict) else []
        if not any(_HOOK_MARKER in str(h.get("command", "")) for h in hooks
                   if isinstance(h, dict)):
            kept.append(entry)
    return kept


def _voscus_entries(event: str) -> list[dict[str, Any]]:
    # onFailure=block: if the hook cannot even start (say its virtual
    # environment was deleted), Claude Code blocks the call instead of
    # running it unchecked. Verified against Claude Code 2.1.335.
    return [{"matcher": matcher, "hooks": [
        {"type": "command", "command": _hook_command(event), "timeout": 30,
         "onFailure": "block"}]} for matcher in HOOK_MATCHERS]


def _ensure_gitignored(project_dir: Path, lines: tuple[str, ...]) -> list[str]:
    gitignore = project_dir / ".gitignore"
    if not gitignore.exists() and not (project_dir / ".git").exists():
        return []
    existing = gitignore.read_text(encoding="utf-8") if gitignore.exists() else ""
    present = {line.strip() for line in existing.splitlines()}
    missing = [line for line in lines if line not in present]
    if missing:
        prefix = "" if not existing or existing.endswith("\n") else "\n"
        gitignore.write_text(existing + prefix + "\n".join(missing) + "\n", encoding="utf-8")
    return missing


def install(project_dir: Path | None = None, *, user: bool = False) -> list[str]:
    """Wire both hooks into Claude Code settings. Idempotent. Returns a report.

    Project scope (default) writes .claude/settings.local.json in ``project_dir``;
    ``user=True`` writes ~/.claude/settings.json, covering every project. Each
    project still keeps its own audit trail in its .voscus/ directory.
    """
    settings_path = _settings_path(project_dir, user)
    settings = _read_settings(settings_path)
    hooks = settings.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise HookError(f"{settings_path}: 'hooks' is not an object")
    for event, name in (("PreToolUse", "pre-tool-use"), ("PostToolUse", "post-tool-use")):
        hooks[event] = _without_voscus(list(hooks.get(event) or [])) + _voscus_entries(name)
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    settings_path.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")

    scope = "every project you open in Claude Code" if user else "this project, just you"
    report = [f"Hooks added to {settings_path} ({scope})"]
    state = _ensure_state_dir(_user_home() if user else project_dir)
    policy = state / POLICY_FILE
    if not policy.exists():
        shutil.copyfile(_BUNDLED_POLICY, policy)
        report.append(f"Policy copied to {policy} (edit it to change the rules)")
    else:
        report.append(f"Kept your existing policy at {policy}")
    if not user:
        ignored = _ensure_gitignored(project_dir, (f"{STATE_DIR}/", ".claude/settings.local.json"))
        if ignored:
            report.append("Added to .gitignore: " + ", ".join(ignored))
    return report


def uninstall(project_dir: Path | None = None, *, user: bool = False) -> list[str]:
    """Remove Voscus's hooks from the chosen settings file; keep .voscus/ intact."""
    settings_path = _settings_path(project_dir, user)
    settings = _read_settings(settings_path)
    hooks = settings.get("hooks")
    if not isinstance(hooks, dict):
        return [f"No Voscus hooks found in {settings_path}"]
    for event in ("PreToolUse", "PostToolUse"):
        if event in hooks:
            kept = _without_voscus(list(hooks[event] or []))
            if kept:
                hooks[event] = kept
            else:
                del hooks[event]
    if not hooks:
        del settings["hooks"]
    settings_path.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")
    where = _user_home() if user else project_dir
    return [f"Hooks removed from {settings_path}",
            f"Your policy and audit trail are still in {where / STATE_DIR}"]
