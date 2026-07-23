"""Structured logging + secret redaction for the Voscus SDK.

All SDK log records go through the ``voscus_sdk`` logger. The library never
configures handlers or levels itself (that is the application's job) — it only
emits records with structured ``extra=`` fields.

Redaction is defense-in-depth: even though the SDK never intentionally logs the
API key, any header/payload passed to :func:`redact` has its secret-bearing
fields replaced with :data:`REDACTED` before it can reach a handler. The
explicit safe identifiers ``request_id`` and ``idempotency_key`` are whitelisted
so they remain visible for tracing.
"""

from __future__ import annotations

import logging
from typing import Any, Mapping

__all__ = ["logger", "REDACTED", "redact", "is_sensitive_key"]

logger = logging.getLogger("voscus_sdk")

REDACTED = "***REDACTED***"

# Substrings that mark a field name as secret-bearing (matched case-insensitively
# against a normalized key). Anything ending in ``_key`` or literally ``key`` is
# also treated as secret (covers api_key, agent_key, admin_key, ...).
_SENSITIVE_TOKENS = (
    "authorization",
    "api_key",
    "apikey",
    "secret",
    "token",
    "cookie",
    "password",
    "passwd",
    "credential",
    "private",
    "session",
)

# Explicitly safe identifiers that must never be redacted — they are non-secret
# tracing values the SDK deliberately logs.
_SAFE_KEYS = frozenset({"idempotency_key", "request_id", "x_request_id"})


def is_sensitive_key(key: str) -> bool:
    """Return True if a field/header name should have its value redacted."""
    normalized = key.lower().replace("-", "_")
    if normalized in _SAFE_KEYS:
        return False
    if any(token in normalized for token in _SENSITIVE_TOKENS):
        return True
    return normalized == "key" or normalized.endswith("_key")


def redact(value: Any) -> Any:
    """Recursively copy ``value``, replacing secret-bearing fields with
    :data:`REDACTED`.

    Mappings and sequences are walked; scalars pass through unchanged. The input
    is never mutated.
    """
    if isinstance(value, Mapping):
        return {
            key: (REDACTED if is_sensitive_key(str(key)) else redact(item))
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    return value
