"""Idempotency ledger — atomic claim as the authority (D14, R4).

A mutating request first attempts an atomic INSERT into ``github_gateway_requests``.
The PRIMARY KEY makes the database the race-free authority: the winner owns the
pipeline; a loser loads the existing row and either replays the stored result,
reports the in-progress status, or (different fingerprint) is rejected. The ledger
stores only safe metadata + the normalized safe result — never tokens, content, or
secret inputs.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any

__all__ = [
    "LedgerRow",
    "claim",
    "load",
    "update",
    "ACTIVE_STATUSES",
    "TERMINAL_STATUSES",
]

ACTIVE_STATUSES = frozenset({"claimed", "awaiting_approval", "executing"})
TERMINAL_STATUSES = frozenset({"succeeded", "failed", "blocked"})
_UPDATABLE = frozenset(
    {"status", "action_id", "decision_id", "approval_id", "execution_id", "safe_result_json"}
)


@dataclass(frozen=True)
# pylint: disable=too-many-instance-attributes
class LedgerRow:
    """One idempotency-ledger row (safe metadata only)."""

    idempotency_key: str
    request_fingerprint: str
    status: str
    operation: str
    repository: str
    action_id: str | None
    decision_id: str | None
    approval_id: str | None
    execution_id: str | None
    safe_result_json: str | None

    @property
    def safe_result(self) -> dict[str, Any] | None:
        if not self.safe_result_json:
            return None
        try:
            return json.loads(self.safe_result_json)
        except json.JSONDecodeError:
            return None


def claim(
    conn: sqlite3.Connection, *,
    idempotency_key: str, request_fingerprint: str, operation: str, repository: str,
) -> bool:
    """Atomically claim the key. Return True if we own it, False on a conflict."""
    try:
        with conn:
            conn.execute(
                "INSERT INTO github_gateway_requests "
                "(idempotency_key, request_fingerprint, status, operation, repository) "
                "VALUES (?, ?, 'claimed', ?, ?)",
                (idempotency_key, request_fingerprint, operation, repository),
            )
        return True
    except sqlite3.IntegrityError:
        return False


def load(conn: sqlite3.Connection, idempotency_key: str) -> LedgerRow | None:
    """Load a ledger row by key, or None."""
    row = conn.execute(
        "SELECT idempotency_key, request_fingerprint, status, operation, repository, "
        "action_id, decision_id, approval_id, execution_id, safe_result_json "
        "FROM github_gateway_requests WHERE idempotency_key = ?",
        (idempotency_key,),
    ).fetchone()
    if row is None:
        return None
    return LedgerRow(*row)


def update(conn: sqlite3.Connection, idempotency_key: str, **fields: Any) -> None:
    """Update allowed ledger fields + ``updated_at`` for a claimed key."""
    unknown = set(fields) - _UPDATABLE
    if unknown:
        raise ValueError(f"cannot update ledger fields: {sorted(unknown)!r}")
    if not fields:
        return
    assignments = ", ".join(f"{name} = ?" for name in fields)
    values = list(fields.values()) + [idempotency_key]
    with conn:
        conn.execute(
            f"UPDATE github_gateway_requests SET {assignments}, "
            f"updated_at = CURRENT_TIMESTAMP WHERE idempotency_key = ?",
            values,
        )
