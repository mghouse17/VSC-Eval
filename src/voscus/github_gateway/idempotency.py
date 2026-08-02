"""Idempotency ledger — atomic claim as the authority (D14, R4).

A mutating request first attempts an atomic INSERT into ``github_gateway_requests``.
The PRIMARY KEY makes the database the race-free authority: the winner owns the
pipeline; a loser loads the existing row and either replays the stored result,
reports the in-progress status, or (different fingerprint) is rejected. The ledger
stores only safe metadata + the normalized safe result — never tokens, content, or
secret inputs.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from voscus.db.txn import unit_of_work

__all__ = [
    "LedgerRow",
    "LedgerIdentity",
    "ClaimResult",
    "claim",
    "load",
    "update",
    "heartbeat",
    "ACTIVE_STATUSES",
    "TERMINAL_STATUSES",
    "recovery_reference",
    "list_recovery_candidates",
    "find_recovery_candidate",
]

ACTIVE_STATUSES = frozenset({"claimed", "awaiting_approval", "executing"})
TERMINAL_STATUSES = frozenset(
    {"succeeded", "failed", "blocked", "unknown", "abandoned"}
)
_UPDATABLE = frozenset(
    {
        "status", "action_id", "decision_id", "approval_id", "execution_id",
        "safe_result_json", "external_correlation_id",
        "external_state_evidence_json",
    }
)


@dataclass(frozen=True)
class LedgerIdentity:
    """Tenant-scoped identity for one caller-supplied operation key."""

    principal_id: str
    project_id: str
    idempotency_key: str

    @property
    def execution_idempotency_key(self) -> str:
        """Collision-safe derived key for the execution table's project scope."""
        material = "\0".join(
            (self.principal_id, self.project_id, self.idempotency_key)
        ).encode("utf-8")
        return "github:" + hashlib.sha256(material).hexdigest()


@dataclass(frozen=True)
# pylint: disable=too-many-instance-attributes
class LedgerRow:
    """One idempotency-ledger row (safe metadata only)."""

    principal_id: str
    project_id: str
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
    lease_owner: str | None
    lease_expires_at: str | None
    heartbeat_at: str | None
    fencing_token: int
    external_correlation_id: str | None
    external_state_evidence_json: str | None

    @property
    def identity(self) -> LedgerIdentity:
        return LedgerIdentity(
            self.principal_id, self.project_id, self.idempotency_key
        )

    @property
    def safe_result(self) -> dict[str, Any] | None:
        if not self.safe_result_json:
            return None
        try:
            return json.loads(self.safe_result_json)
        except json.JSONDecodeError:
            return None

    @property
    def external_state_evidence(self) -> dict[str, Any] | None:
        if not self.external_state_evidence_json:
            return None
        try:
            value = json.loads(self.external_state_evidence_json)
        except json.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    def lease_is_live(self, now: datetime) -> bool:
        return _lease_live(self, now)


@dataclass(frozen=True)
class ClaimResult:
    """A new owner, a fenced replacement owner, or a non-owning replay."""

    row: LedgerRow
    owned: bool
    resumed: bool = False


_TS_FORMAT = "%Y-%m-%d %H:%M:%S"


def _format_ts(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime(_TS_FORMAT)


def _lease_live(row: LedgerRow, now: datetime) -> bool:
    if not row.lease_expires_at:
        return False
    expires = datetime.strptime(row.lease_expires_at, _TS_FORMAT).replace(
        tzinfo=timezone.utc
    )
    return expires > now


def claim(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection, *,
    identity: LedgerIdentity, request_fingerprint: str, operation: str, repository: str,
    lease_owner: str, lease_seconds: int = 300, now: datetime | None = None,
) -> ClaimResult:
    """Atomically claim or fence one pre-dispatch GitHub operation."""
    moment = now or datetime.now(timezone.utc)
    try:
        with unit_of_work(conn):
            conn.execute(
                "INSERT INTO github_gateway_requests "
                "(principal_id, project_id, idempotency_key, request_fingerprint, "
                "status, operation, repository, "
                "lease_owner, lease_expires_at, heartbeat_at, fencing_token) "
                "VALUES (?, ?, ?, ?, 'claimed', ?, ?, ?, ?, ?, 1)",
                (identity.principal_id, identity.project_id, identity.idempotency_key,
                 request_fingerprint, operation, repository,
                 lease_owner, _format_ts(moment + timedelta(seconds=lease_seconds)),
                 _format_ts(moment)),
            )
    except sqlite3.IntegrityError:
        existing = load(conn, identity)
        assert existing is not None
        if (
            existing.request_fingerprint != request_fingerprint
            or existing.status in TERMINAL_STATUSES
            or existing.status == "executing"
            or _lease_live(existing, moment)
        ):
            return ClaimResult(existing, owned=False)
        with unit_of_work(conn):
            cursor = conn.execute(
                "UPDATE github_gateway_requests SET lease_owner = ?, "
                "lease_expires_at = ?, heartbeat_at = ?, "
                "fencing_token = fencing_token + 1, updated_at = CURRENT_TIMESTAMP "
                "WHERE principal_id = ? AND project_id = ? AND idempotency_key = ? "
                "AND fencing_token = ? AND status = ? "
                "AND (lease_expires_at IS NULL OR lease_expires_at <= ?)",
                (lease_owner, _format_ts(moment + timedelta(seconds=lease_seconds)),
                 _format_ts(moment), identity.principal_id, identity.project_id,
                 identity.idempotency_key, existing.fencing_token,
                 existing.status, _format_ts(moment)),
            )
        fresh = load(conn, identity)
        assert fresh is not None
        return ClaimResult(fresh, owned=cursor.rowcount == 1,
                           resumed=cursor.rowcount == 1)
    fresh = load(conn, identity)
    assert fresh is not None
    return ClaimResult(fresh, owned=True)


def load(conn: sqlite3.Connection, identity: LedgerIdentity) -> LedgerRow | None:
    """Load a ledger row by key, or None."""
    row = conn.execute(
        "SELECT principal_id, project_id, idempotency_key, request_fingerprint, "
        "status, operation, repository, "
        "action_id, decision_id, approval_id, execution_id, safe_result_json "
        ", lease_owner, lease_expires_at, heartbeat_at, fencing_token, "
        "external_correlation_id, external_state_evidence_json "
        "FROM github_gateway_requests WHERE principal_id = ? AND project_id = ? "
        "AND idempotency_key = ?",
        (identity.principal_id, identity.project_id, identity.idempotency_key),
    ).fetchone()
    if row is None:
        return None
    return LedgerRow(*row)


def update(
    conn: sqlite3.Connection, identity: LedgerIdentity, *,
    expected_fencing_token: int, **fields: Any,
) -> None:
    """Update allowed ledger fields + ``updated_at`` for a claimed key."""
    unknown = set(fields) - _UPDATABLE
    if unknown:
        raise ValueError(f"cannot update ledger fields: {sorted(unknown)!r}")
    if not fields:
        return
    terminal = fields.get("status") in TERMINAL_STATUSES
    assignments = ", ".join(f"{name} = ?" for name in fields)
    if terminal:
        assignments += ", lease_owner = NULL, lease_expires_at = NULL"
    values = list(fields.values()) + [
        identity.principal_id, identity.project_id, identity.idempotency_key,
        expected_fencing_token,
    ]
    with unit_of_work(conn):
        cursor = conn.execute(
            f"UPDATE github_gateway_requests SET {assignments}, "
            f"updated_at = CURRENT_TIMESTAMP WHERE principal_id = ? "
            f"AND project_id = ? AND idempotency_key = ? "
            f"AND fencing_token = ?",
            values,
        )
    if cursor.rowcount != 1:
        raise RuntimeError("stale GitHub gateway owner")


def heartbeat(
    conn: sqlite3.Connection, identity: LedgerIdentity, *,
    expected_fencing_token: int, lease_seconds: int = 300,
    now: datetime | None = None,
) -> LedgerRow:
    """Renew one active gateway owner; stale or terminal owners fail closed."""
    moment = now or datetime.now(timezone.utc)
    with unit_of_work(conn):
        cursor = conn.execute(
            "UPDATE github_gateway_requests SET lease_expires_at = ?, "
            "heartbeat_at = ?, updated_at = CURRENT_TIMESTAMP "
            "WHERE principal_id = ? AND project_id = ? AND idempotency_key = ? "
            "AND fencing_token = ? AND lease_owner IS NOT NULL "
            "AND status IN ('claimed', 'awaiting_approval', 'executing')",
            (_format_ts(moment + timedelta(seconds=lease_seconds)),
             _format_ts(moment), identity.principal_id, identity.project_id,
             identity.idempotency_key, expected_fencing_token),
        )
    if cursor.rowcount != 1:
        raise RuntimeError("stale GitHub gateway owner heartbeat")
    fresh = load(conn, identity)
    assert fresh is not None
    return fresh


def release(
    conn: sqlite3.Connection, identity: LedgerIdentity, *, expected_fencing_token: int,
) -> None:
    """Release a pre-dispatch lease so a replacement can fence immediately."""
    with unit_of_work(conn):
        conn.execute(
            "UPDATE github_gateway_requests SET lease_owner = NULL, "
            "lease_expires_at = NULL WHERE principal_id = ? AND project_id = ? "
            "AND idempotency_key = ? "
            "AND fencing_token = ? AND status != 'executing'",
            (identity.principal_id, identity.project_id, identity.idempotency_key,
             expected_fencing_token),
        )


def recovery_reference(row: LedgerRow) -> str:
    """Return a stable opaque reference that never exposes the operation key."""
    material = "\0".join(
        (row.principal_id, row.project_id, row.idempotency_key)
    ).encode("utf-8")
    return "gh_" + hashlib.sha256(material).hexdigest()


def list_recovery_candidates(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection, *, principal_id: str, project_id: str,
    status: str = "all", now: datetime | None = None, limit: int = 100,
) -> list[LedgerRow]:
    """List only UNKNOWN or expired/ownerless active rows in one tenant scope."""
    moment = _format_ts(now or datetime.now(timezone.utc))
    clauses = ["principal_id = ?", "project_id = ?"]
    values: list[Any] = [principal_id, project_id]
    unknown = "status = 'unknown'"
    stuck = (
        "(status IN ('claimed', 'awaiting_approval', 'executing') "
        "AND (lease_owner IS NULL OR lease_expires_at IS NULL OR lease_expires_at <= ?))"
    )
    if status == "unknown":
        clauses.append(unknown)
    elif status == "stuck":
        clauses.append(stuck)
        values.append(moment)
    else:
        clauses.append(f"({unknown} OR {stuck})")
        values.append(moment)
    values.append(limit)
    rows = conn.execute(
        "SELECT principal_id, project_id, idempotency_key, request_fingerprint, "
        "status, operation, repository, action_id, decision_id, approval_id, "
        "execution_id, safe_result_json, lease_owner, lease_expires_at, heartbeat_at, "
        "fencing_token, external_correlation_id, external_state_evidence_json "
        "FROM github_gateway_requests WHERE " + " AND ".join(clauses) +
        " ORDER BY updated_at ASC LIMIT ?", values,
    ).fetchall()
    return [LedgerRow(*row) for row in rows]


def find_recovery_candidate(
    conn: sqlite3.Connection, *, principal_id: str, project_id: str, reference: str,
) -> LedgerRow | None:
    """Find an opaque reference without searching outside its authenticated scope."""
    for row in list_recovery_candidates(
        conn, principal_id=principal_id, project_id=project_id, limit=1000,
    ):
        if hmac.compare_digest(recovery_reference(row), reference):
            return row
    return None
