"""Secret detection, redaction, and keyed HMAC binding (S6).

Secret values are never stored or plain-hashed. They are represented by presence
+ location + a keyed ``HMAC(server_key, normalized_value)`` binding suitable for
stable revalidation without enabling offline guessing.
"""

from __future__ import annotations

import hmac
import re
from hashlib import sha256

__all__ = [
    "REDACTED",
    "is_secret_name",
    "is_secret_flag",
    "hmac_bind",
    "sha256_hex",
    "redact_output",
]

REDACTED = "<redacted>"

# key=value / key: value where key names a secret, and long high-entropy tokens.
_OUTPUT_KV_RE = re.compile(
    r"(?i)\b(api[_\-]?key|secret|token|password|passwd|authorization|access[_\-]?key)"
    r"\b\s*[:=]\s*\S+"
)
_OUTPUT_TOKEN_RE = re.compile(r"\b[A-Za-z0-9+/=_\-]{32,}\b")


def redact_output(text: str, *, limit: int = 4096) -> str:
    """Return a length-bounded, secret-scrubbed summary of command output (D13)."""
    scrubbed = _OUTPUT_KV_RE.sub(REDACTED, text[:limit])
    scrubbed = _OUTPUT_TOKEN_RE.sub(REDACTED, scrubbed)
    return scrubbed

_SECRET_NAME_RE = re.compile(
    r"(?i)(?:^|[_\-.])(?:api[_\-]?key|secret|token|password|passwd|credential|"
    r"auth|private[_\-]?key|access[_\-]?key)"
)
_SECRET_FLAG_RE = re.compile(
    r"(?i)^--?(?:password|passwd|token|secret|api[_\-]?key|auth[_\-]?token|"
    r"access[_\-]?key|credential|p)$"
)


def is_secret_name(name: str) -> bool:
    """Whether an environment variable / key name denotes a secret."""
    return bool(_SECRET_NAME_RE.search(name))


def is_secret_flag(token: str) -> bool:
    """Whether a CLI flag conventionally introduces a secret value."""
    return bool(_SECRET_FLAG_RE.match(token))


def hmac_bind(key: bytes, value: str) -> str:
    """Return a keyed HMAC-SHA256 hex binding of a secret value (S6)."""
    return hmac.new(key, value.encode("utf-8"), sha256).hexdigest()


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 hex digest of ``data`` (non-secret content only)."""
    return sha256(data).hexdigest()
