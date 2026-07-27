"""Argument analysis (S1): argv facts without treating punctuation as shell syntax.

Under ``shell=False`` metacharacters are passed literally, so this module never
rejects an argument for containing ``; | & $ > < ( ) * ?``. It only flags NUL
bytes, redacts secret-bearing tokens, extracts interpreted URLs, and classifies
catastrophic destructive commands.
"""

from __future__ import annotations

import re

from voscus.guarded_shell.models import ArgumentAssessment
from voscus.guarded_shell.redaction import REDACTED, is_secret_flag, is_secret_name

__all__ = ["assess_arguments", "is_destructive_command"]

_URL_RE = re.compile(r"(?i)\b(?:https?|ftp|git|ssh)://[^\s]+")

# Catastrophic system commands (checked case-insensitively over the argv).
_DESTRUCTIVE_PATTERNS: tuple[tuple[str, ...], ...] = (
    ("rm", "-rf", "/"),
    ("rm", "-fr", "/"),
    ("mkfs",),
    ("shutdown",),
    ("reboot",),
    ("halt",),
    ("format",),
)


def _secret_indexes(argv: tuple[str, ...]) -> set[int]:
    """Indexes of argv elements that carry secret material."""
    indexes: set[int] = set()
    for i, token in enumerate(argv):
        if "=" in token:
            key = token.split("=", 1)[0]
            if is_secret_name(key):
                indexes.add(i)
        if i > 0 and is_secret_flag(argv[i - 1]):
            indexes.add(i)
    return indexes


def assess_arguments(argv: tuple[str, ...]) -> ArgumentAssessment:
    """Assess the full argv (executable + arguments)."""
    has_nul = any("\x00" in token for token in argv)
    secret_idx = _secret_indexes(argv)
    redacted = tuple(
        REDACTED if i in secret_idx else token for i, token in enumerate(argv)
    )
    urls = tuple(sorted({m.group(0) for token in argv for m in _URL_RE.finditer(token)}))
    return ArgumentAssessment(
        redacted_argv=redacted,
        secret_indexes=tuple(sorted(secret_idx)),
        interpreted_urls=urls,
        has_nul=has_nul,
    )


def is_destructive_command(executable_basename: str, arguments: tuple[str, ...]) -> bool:
    """Detect a catastrophic destructive system command."""
    tokens = tuple(t.lower() for t in (executable_basename, *arguments))
    lowered = set(tokens)
    for pattern in _DESTRUCTIVE_PATTERNS:
        if all(part in lowered for part in pattern):
            return True
    # Windows recursive force delete: del /s /q or rd /s.
    if tokens[0] in {"del", "erase", "rd", "rmdir"} and (
        "/s" in lowered or "/q" in lowered
    ):
        return True
    # dd writing to a device.
    if tokens[0] == "dd" and any(a.lower().startswith("of=/dev/") for a in arguments):
        return True
    return False
