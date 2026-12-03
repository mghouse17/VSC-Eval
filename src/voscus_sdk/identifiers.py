"""Portable RFC 9562 UUIDv7 identifier generation for the Voscus SDK.

``uuid.uuid7()`` only exists on Python 3.14+, but the SDK (and the CI matrix)
must run on 3.12. This module hand-rolls a spec-compliant UUIDv7 from
``time.time_ns()`` + ``os.urandom`` so identifier generation is portable across
every supported interpreter and never depends on the standard library gaining
the constructor.

Two prefixed forms are exposed:

- ``generate_request_id()`` -> ``"req_<uuidv7>"`` — one HTTP *attempt*. A fresh
  request id is minted for every attempt (including each retry) so a single
  logical call that is retried produces distinct, traceable attempt ids.
- ``generate_idempotency_key()`` -> ``"idem_<uuidv7>"`` — one logical *mutation*.
  The same idempotency key is reused across all retries of that mutation so the
  server can collapse duplicates.
"""

from __future__ import annotations

import os
import time
import uuid
from urllib.parse import quote

from voscus_sdk.exceptions import VoscusValidationError

__all__ = [
    "uuid7",
    "generate_request_id",
    "generate_idempotency_key",
    "require_idempotency_key",
    "path_segment",
    "REQUEST_ID_PREFIX",
    "IDEMPOTENCY_KEY_PREFIX",
]

REQUEST_ID_PREFIX = "req_"
IDEMPOTENCY_KEY_PREFIX = "idem_"
IDEMPOTENCY_KEY_MAX_LEN = 256

# Bit layout of a UUIDv7 (RFC 9562 §5.7), most-significant bit first:
#   48 bits  unix_ts_ms   — Unix epoch milliseconds
#    4 bits  version      — 0b0111 (7)
#   12 bits  rand_a       — random
#    2 bits  variant      — 0b10
#   62 bits  rand_b       — random
_VERSION_7 = 0x7
_VARIANT_RFC4122 = 0b10


def uuid7() -> uuid.UUID:
    """Return a new time-ordered RFC 9562 UUIDv7.

    Portable: does not rely on ``uuid.uuid7`` (Python 3.14+). The 48-bit
    millisecond timestamp makes successive values roughly monotonic and
    index-friendly; the remaining 74 bits are cryptographically random.
    """
    unix_ts_ms = time.time_ns() // 1_000_000
    # 74 random bits: 12 for rand_a, 62 for rand_b. Draw 10 bytes (80 bits).
    rand = int.from_bytes(os.urandom(10), "big")
    rand_a = (rand >> 62) & 0xFFF
    rand_b = rand & ((1 << 62) - 1)

    value = (unix_ts_ms & ((1 << 48) - 1)) << 80
    value |= _VERSION_7 << 76
    value |= rand_a << 64
    value |= _VARIANT_RFC4122 << 62
    value |= rand_b
    return uuid.UUID(int=value)


def generate_request_id() -> str:
    """Return a fresh per-attempt request id, ``req_<uuidv7>``."""
    return f"{REQUEST_ID_PREFIX}{uuid7()}"


def generate_idempotency_key() -> str:
    """Return a fresh per-mutation idempotency key, ``idem_<uuidv7>``."""
    return f"{IDEMPOTENCY_KEY_PREFIX}{uuid7()}"


def require_idempotency_key(value: object) -> str:
    """Validate a caller-retained logical-mutation key before network I/O."""
    if not isinstance(value, str) or not value.strip():
        raise VoscusValidationError("idempotency_key must be a non-empty string")
    key = value.strip()
    if (len(key) > IDEMPOTENCY_KEY_MAX_LEN
            or not key.isascii() or not key.isprintable()):
        raise VoscusValidationError(
            "idempotency_key must be printable ASCII at most 256 characters"
        )
    return key


def path_segment(value: object, *, field: str) -> str:
    """Return a server identifier encoded as exactly ONE URL path segment.

    Identifiers are opaque server-minted strings, so no format is assumed;
    only values that can never be an identifier are refused, before any
    network I/O: non-strings, empty/whitespace-only, ``.``/``..`` and anything
    non-printable. Everything else is percent-encoded with no safe characters,
    so an identifier can never add path segments, a query or a fragment — an
    id such as ``"../admin/reload-policy"`` cannot retarget an authenticated
    request to a different endpoint. Ordinary ids (UUIDs, ``sess_…``,
    ``gh_…``) contain only unreserved characters and are sent unchanged.
    """
    if (not isinstance(value, str) or not value.strip()
            or value in {".", ".."} or not value.isprintable()):
        raise VoscusValidationError(f"{field} must be a non-empty identifier string")
    return quote(value, safe="")
