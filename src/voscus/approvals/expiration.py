"""Server-side approval-expiration projection (pure; no I/O, no client clocks).

The single place that turns persisted timestamps into the operator-facing
``created_at`` / ``expires_at`` / ``remaining_seconds`` / ``expired`` fields, so the
list endpoint and the detail composer agree exactly. ``remaining_seconds`` floors at 0;
an approval with no ``expires_at`` never expires.
"""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any

from voscus.domain_model.common import format_utc

__all__ = ["effective_status", "expiration_fields", "is_expired"]


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def is_expired(
    status: str, expires_at: datetime | None, *, now: datetime
) -> bool:
    """True if the approval is effectively expired at ``now``.

    An already-``expired`` status counts, and so does a still-pending approval whose
    ``expires_at`` has passed (the lazy sweep may not have run yet). No ``expires_at``
    ⇒ never expires.
    """
    if status == "expired":
        return True
    if expires_at is None:
        return False
    return _as_utc(now) >= _as_utc(expires_at)


def effective_status(status: str, expires_at: datetime | None, *, now: datetime) -> str:
    """The status a reader should SEE, which is not always the one stored.

    An approval whose deadline has passed is expired whether or not a writer has
    got round to recording it. Previously the read paths forced that agreement by
    *writing* -- a lazy sweep on every list and detail request -- which made a GET
    take a write transaction, append to the audit chain, and (because it re-ran per
    page) insert rows mid-traversal at their immutable created_at position, where a
    cursor had already passed them. The read caused its own omission.

    Projecting instead of writing removes all three problems. Materialization still
    happens, on the authorized mutation paths where it belongs:
    ``DatabaseService.resolve_approval`` expires a due approval in its own
    transaction before resolving, so the *write* path stays fail-closed
    independently of anything here.

    Used by the filter predicate AND the response body, so what a caller filters on
    and what they are shown can never disagree.
    """
    return "expired" if is_expired(status, expires_at, now=now) else status


def expiration_fields(
    *,
    status: str,
    created_at: datetime | None,
    expires_at: datetime | None,
    now: datetime,
) -> dict[str, Any]:
    """Return the operator-facing expiration block, computed server-side."""
    now = _as_utc(now)
    remaining: int | None = None
    if expires_at is not None:
        delta = (_as_utc(expires_at) - now).total_seconds()
        remaining = max(0, math.floor(delta))
    return {
        # format_utc, not a second private converter: _as_utc stays for the
        # arithmetic above, but serialization has exactly one owner.
        "created_at": format_utc(created_at),
        "expires_at": format_utc(expires_at),
        "remaining_seconds": remaining,
        "expired": is_expired(status, expires_at, now=now),
    }
