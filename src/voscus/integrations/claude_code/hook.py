"""Entry point for ``voscus hook claude-code``: stdin event in, verdict out.

Claude Code treats a hook that crashes as a non-blocking error and runs the tool
anyway, which would make every bug here fail open. So nothing escapes ``decide``:
any failure becomes an ``ask`` that names no internals, and ``run`` only exits 2
(which blocks the tool) if even rendering that answer fails.
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path
from typing import TextIO

from voscus.integrations.claude_code.files import FILE_TOOLS, evaluate_file_tool
from voscus.integrations.claude_code.protocol import (
    HookProtocolError,
    HookResponse,
    Verdict,
    parse_event,
    render_response,
)

__all__ = ["decide", "run"]

_log = logging.getLogger(__name__)
_BUNDLED_POLICY = Path(__file__).resolve().parents[2] / "bundled_policies" / "claude_code.yaml"
_POLICY_ENV = "VOSCUS_CLAUDE_CODE_POLICY"
_UNEVALUABLE = HookResponse(Verdict.ASK, "this action could not be evaluated")


def _policy_path() -> Path:
    """An explicit override is used as given and never replaced by the bundled
    policy if it is broken; the load then fails and the call asks (fail closed)."""
    override = os.environ.get(_POLICY_ENV)
    return Path(override) if override is not None else _BUNDLED_POLICY


def decide(raw: str) -> HookResponse:
    """Evaluate one raw hook event. Never raises."""
    try:
        event = parse_event(raw)
        if event.tool_name in FILE_TOOLS:
            return evaluate_file_tool(event, _policy_path())
        return HookResponse(Verdict.ALLOW)  # not governed yet; Claude Code's own rules apply
    except HookProtocolError:
        return HookResponse(Verdict.ASK, "the hook input was not understood")
    except Exception as exc:  # pylint: disable=broad-exception-caught  # fail closed: ask
        _log.error("claude_code_hook_failure exception_type=%s", type(exc).__name__)
        return _UNEVALUABLE


def run(stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    """Read one event, write the answer, return the process exit code."""
    try:
        answer = render_response(decide((stdin or sys.stdin).read()))
        if answer:
            (stdout or sys.stdout).write(answer + "\n")
        return 0
    except Exception as exc:  # pylint: disable=broad-exception-caught  # last resort: block
        print(f"voscus: hook failed closed ({type(exc).__name__})", file=sys.stderr)
        return 2
