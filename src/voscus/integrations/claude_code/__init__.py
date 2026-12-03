"""Claude Code PreToolUse adapter: evaluate a tool call locally before it runs."""

from voscus.integrations.claude_code.hook import decide, run

__all__ = ["decide", "run"]
