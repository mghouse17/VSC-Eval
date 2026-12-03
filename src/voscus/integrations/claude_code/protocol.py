"""Claude Code PreToolUse hook protocol: parse the event, render the answer.

Kept free of policy logic so the wire format can be tested on its own. The answer
side is deliberately small: Claude Code reads a ``permissionDecision`` of ``ask``
or ``deny`` and otherwise runs its own permission flow, so ALLOW and WARN render as
nothing and Voscus can only ever narrow what Claude Code would have allowed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping

__all__ = ["HookEvent", "HookProtocolError", "HookResponse", "Verdict", "parse_event",
           "render_response"]

_MAX_REASON = 500


class HookProtocolError(ValueError):
    """The hook input was not a well-formed PreToolUse event."""


class Verdict(str, Enum):
    """What the adapter tells Claude Code to do."""

    ALLOW = "allow"  # no output; Claude Code's own permissions apply
    WARN = "warn"    # allowed, but the decision is recorded; renders like ALLOW
    ASK = "ask"      # a person must confirm
    DENY = "deny"    # the tool call does not run


@dataclass(frozen=True)
class HookEvent:
    """The parts of a PreToolUse event the adapter uses."""

    tool_name: str
    tool_input: Mapping[str, Any]
    cwd: str
    session_id: str | None = None


@dataclass(frozen=True)
class HookResponse:
    """A verdict plus the one-line reason shown to the person or to Claude."""

    verdict: Verdict
    reason: str = ""


def parse_event(raw: str) -> HookEvent:
    """Parse stdin into a HookEvent, rejecting anything malformed."""
    try:
        data = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise HookProtocolError("input is not valid JSON") from exc
    if not isinstance(data, dict):
        raise HookProtocolError("input must be a JSON object")
    name = data.get("hook_event_name", "PreToolUse")
    if name != "PreToolUse":
        raise HookProtocolError("only PreToolUse events are supported")
    tool_name, tool_input, cwd = data.get("tool_name"), data.get("tool_input"), data.get("cwd")
    if not isinstance(tool_name, str) or not tool_name:
        raise HookProtocolError("tool_name is required")
    if not isinstance(tool_input, dict):
        raise HookProtocolError("tool_input must be an object")
    if not isinstance(cwd, str) or not cwd:
        raise HookProtocolError("cwd is required")
    session = data.get("session_id")
    return HookEvent(tool_name, tool_input, cwd, session if isinstance(session, str) else None)


def one_line(text: str) -> str:
    """Collapse whitespace and bound length so a reason is always a short single line."""
    flat = " ".join(str(text).split())
    return flat if len(flat) <= _MAX_REASON else flat[: _MAX_REASON - 3] + "..."


def render_response(response: HookResponse) -> str:
    """Return the JSON Claude Code expects, or "" when Voscus has nothing to add."""
    if response.verdict not in (Verdict.ASK, Verdict.DENY):
        return ""
    return json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": response.verdict.value,
        "permissionDecisionReason": f"Voscus: {one_line(response.reason)}",
    }})
