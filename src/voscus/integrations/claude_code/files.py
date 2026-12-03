"""Map Claude Code's file tools onto the guarded-filesystem preflight and engine.

Reuses the production connector path (preflight facts, trusted content scan, policy
engine) rather than a second implementation, so a rule means the same thing here as
on the server. Only two things differ, both deliberate:

* The policy is ``claude_code.yaml``, which does not escalate every overwrite.
* An ordinary edit inside the workspace is reported as a ``code_write``. The
  engine's ``data_mutate`` floor would otherwise force an approval for every edit
  of an existing file, and Claude Code already has its own prompt for that. A
  sensitive path keeps the connector's own classification, so it still escalates.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any, Mapping

from voscus.engine.orchestrator import evaluate_action
from voscus.guarded_files import normalizer, preflight
from voscus.guarded_files.config import GuardedFilesystemConfig
from voscus.guarded_files.errors import (
    CredentialReadBlockedError,
    GuardedFilesystemError,
    PathNotFoundError,
    SensitivePathError,
    SymlinkEscapeError,
    WorkspaceEscapeError,
)
from voscus.guarded_files.models import (
    ActorIdentity,
    FilesystemActionRequest,
    FilesystemOperation,
)
from voscus.integrations.claude_code.protocol import HookEvent, HookResponse, Verdict, one_line
from voscus.policy_provider import PolicyProvider

__all__ = ["FILE_TOOLS", "evaluate_file_tool"]

FILE_TOOLS = frozenset({"Write", "Edit", "MultiEdit", "NotebookEdit", "Read"})
_ACTOR = ActorIdentity(actor_type="agent", actor_id="claude-code")
_FROM_ENGINE = {
    "ALLOW": Verdict.ALLOW,
    "WARN": Verdict.WARN,
    "ESCALATE": Verdict.ASK,
    "BLOCK": Verdict.DENY,
}


def _apply_edits(current: str, edits: list[Mapping[str, Any]]) -> str:
    """Apply Edit-style replacements in order; a replacement that can't apply is
    skipped (Claude Code will reject that edit itself), and its new text is kept
    so the scan still sees what the model tried to write."""
    text = current
    for edit in edits:
        old, new = str(edit.get("old_string", "")), str(edit.get("new_string", ""))
        if old and old in text:
            text = text.replace(old, new) if edit.get("replace_all") else text.replace(old, new, 1)
        else:
            text += "\n" + new
    return text


def _read_text(path: Path, limit: int) -> str:
    """Current file text for edit simulation; empty if unreadable or too large."""
    try:
        if path.is_file() and path.stat().st_size <= limit:
            return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass
    return ""


def _target(tool_input: Mapping[str, Any]) -> str:
    raw = tool_input.get("file_path") or tool_input.get("notebook_path")
    if not isinstance(raw, str) or not raw.strip():
        raise GuardedFilesystemError("the tool call names no file")
    return raw


def _request(event: HookEvent, config: GuardedFilesystemConfig) -> FilesystemActionRequest:
    """Build the request whose bytes the connector will scan."""
    tool, inp, path = event.tool_name, event.tool_input, _target(event.tool_input)
    if tool == "Read":
        return FilesystemActionRequest(operation=FilesystemOperation.READ, path=path)
    if tool == "Write":
        content = inp.get("content")
        if not isinstance(content, str):
            raise GuardedFilesystemError("Write has no content")
    elif tool == "NotebookEdit":
        content = str(inp.get("new_source", ""))
    else:
        edits = inp.get("edits") if tool == "MultiEdit" else [inp]
        if not isinstance(edits, list):
            raise GuardedFilesystemError("MultiEdit has no edits")
        current = _read_text(Path(config.workspace_root) / path
                             if not Path(path).is_absolute() else Path(path),
                             config.max_read_bytes)
        content = _apply_edits(current, [e for e in edits if isinstance(e, Mapping)])
    return FilesystemActionRequest(
        operation=FilesystemOperation.WRITE, path=path, content=content,
        overwrite=True, create_parents=True,
    )


def _from_error(exc: GuardedFilesystemError) -> HookResponse:
    """Structural rejections become a verdict; anything unrecognised asks."""
    if isinstance(exc, PathNotFoundError):
        return HookResponse(Verdict.ALLOW)  # nothing there to protect; the tool will fail
    if isinstance(exc, CredentialReadBlockedError):
        return HookResponse(Verdict.ASK, "this reads a credential file")
    if isinstance(exc, SymlinkEscapeError):
        return HookResponse(Verdict.DENY, "a symlink leads outside the workspace")
    if isinstance(exc, WorkspaceEscapeError):
        return HookResponse(Verdict.ASK, "this path is outside the workspace")
    if isinstance(exc, SensitivePathError):
        return HookResponse(Verdict.DENY, "protected Git or Voscus state must not be modified")
    return HookResponse(Verdict.ASK, "this file operation could not be fully assessed")


def evaluate_file_tool(event: HookEvent, policy_path: Path) -> HookResponse:
    """Evaluate one Read/Write/Edit/MultiEdit/NotebookEdit call."""
    config = GuardedFilesystemConfig.for_workspace(event.cwd, policy_path=policy_path)
    policy_set = PolicyProvider.from_file(policy_path).get()
    try:
        request = _request(event, config)
        assessment = preflight.assess(request, _ACTOR, config)
    except GuardedFilesystemError as exc:
        return _from_error(exc)
    if (request.operation is FilesystemOperation.WRITE
            and not assessment.source_sensitivity.sensitive):
        assessment = dataclasses.replace(assessment, action_type="code_write")
    action, observation = normalizer.build_action_and_observation(assessment)
    result = evaluate_action(action=action, policy_set=policy_set,
                             observation=observation, facts_source="connector_observed")
    decision = result.decision_result
    verdict = _FROM_ENGINE[decision.decision.value]
    rules = ", ".join(decision.triggered_rules)
    return HookResponse(verdict, one_line(f"{rules}: {decision.explanation}" if rules
                                          else decision.explanation))
