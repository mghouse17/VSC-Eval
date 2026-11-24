"""Bounded, high-confidence credential scanning (O2, O8, O9).

Pattern-only by default (the entropy heuristic is opt-in): a curated set of
high-confidence credential **value** patterns aligned with the existing
``block-credential-in-payload`` rule (AWS ``AKIA[0-9A-Z]{16}``). Every pattern is
anchored/bounded — no nested quantifiers, no catastrophic backtracking. The scanner
returns only ``secret_detected`` + type names + count + truncation; it **never**
returns, stores, or logs the matched value.
"""

from __future__ import annotations

import math
import re
import time
from collections import Counter

from voscus.observers.models import ObserverLimits, SecretScanResult

__all__ = ["scan_text", "CREDENTIAL_PATTERNS"]

# Curated high-confidence credential VALUE patterns (name → compiled regex). Each is
# bounded (fixed/character-class quantifiers) and backtracking-safe.
CREDENTIAL_PATTERNS: tuple[tuple[str, "re.Pattern[str]"], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key", re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,251}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,120}\b")),
    # Google keys may end in "-", which is not a word character, so a trailing
    # ``\b`` would miss them; a negative lookahead bounds the token instead.
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{20,200}")),
)

# For the opt-in entropy heuristic: a long token immediately assigned to a
# secret-named key. Conservative: value must be >= 32 chars of base64/hex alphabet.
_ENTROPY_CONTEXT = re.compile(
    r"(?i)(?:secret|token|api[_-]?key|password|passwd|access[_-]?key)\s*[:=]\s*"
    r"['\"]?([A-Za-z0-9+/=_\-]{32,200})"
)
_ENTROPY_MIN_BITS = 4.0


def _shannon_entropy(value: str) -> float:
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def scan_text(text: str, limits: ObserverLimits) -> SecretScanResult:
    """Scan text for credential patterns, bounded + fail-closed.

    A byte/time limit truncates the scan and sets ``truncated`` + a stable
    ``stop_reason`` so the caller never treats an incomplete scan as fully safe.
    """
    if not text:
        return SecretScanResult()
    truncated = False
    stop_reason: str | None = None
    if len(text) > limits.max_total_bytes:
        text = text[: limits.max_total_bytes]
        truncated, stop_reason = True, "max_bytes"

    started = time.monotonic()
    types: list[str] = []
    match_count = 0
    for name, pattern in CREDENTIAL_PATTERNS:
        if (time.monotonic() - started) * 1000.0 > limits.timeout_ms:
            truncated, stop_reason = True, "timeout"
            break
        found = pattern.findall(text)
        if found:
            types.append(name)
            match_count += len(found)
            if match_count >= limits.max_matches:
                truncated, stop_reason = True, "max_matches"
                break

    if limits.enable_entropy and match_count < limits.max_matches:
        for candidate in _ENTROPY_CONTEXT.findall(text):
            if _shannon_entropy(candidate) >= _ENTROPY_MIN_BITS:
                types.append("high_entropy")
                match_count += 1
                break

    return SecretScanResult(
        secret_detected=bool(types), secret_types=tuple(dict.fromkeys(types)),
        match_count=match_count, truncated=truncated, stop_reason=stop_reason,
    )
