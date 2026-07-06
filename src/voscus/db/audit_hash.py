"""Hash-chain tamper-evidence for the Voscus audit trail.

Hash Protocol Version: 1

Formula (applied per row at INSERT time, inside the caller's transaction):
    entry_hash = sha256((canonical_row_json + previous_hash).encode("utf-8")).hexdigest()

canonical_row_json is json.dumps with sort_keys=True, separators=(",", ":") of the
14 canonical fields listed in canonicalize_audit_row(). The field list is immutable:
adding, removing, or reordering fields changes the hash format and requires a new
hash protocol version plus a schema migration.

previous_hash is concatenated externally (NOT embedded in the canonical JSON) to avoid
a chicken-and-egg problem. The genesis row uses GENESIS_PREVIOUS_HASH as previous_hash.

Chain ordering uses rowid (SQLite's auto-assigned insertion integer), which is strictly
monotonic within a table. Repository invariant: chain order = physical insertion order.
Future databases may replace rowid with an explicit sequence column.

Legacy rows (NULL entry_hash) are skipped by verify_audit_chain — they pre-date migration
005 and cannot be retrospectively hashed without rewriting the table. Cryptographic
integrity is only provable for rows inserted after migration 005.

SHA-256 is the hash algorithm for Protocol Version 1. Changing the algorithm is a
protocol change and requires a new version.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from typing import Any, Final

GENESIS_PREVIOUS_HASH: Final[str] = "GENESIS"
HASH_PROTOCOL_VERSION: Final[int] = 1

_CANONICAL_FIELDS: Final[tuple[str, ...]] = (
    "audit_id",
    "action_id",
    "decision_id",
    "escalation_id",
    "event_type",
    "actor_type",
    "actor_id",
    "decision",
    "triggered_rules_json",
    "risk_scores_json",
    "blast_radius_json",
    "human_review_json",
    "metadata_json",
    "created_at",
)


@dataclass(frozen=True)
class AuditChainVerificationResult:
    """Result of a full audit chain verification pass."""

    valid: bool
    checked_count: int
    first_failure_audit_id: str | None
    failure_reason: str | None


def canonicalize_audit_row(row: dict[str, Any]) -> str:
    """Produce a deterministic JSON string from the canonical audit row fields."""
    canonical = {field: row.get(field) for field in _CANONICAL_FIELDS}
    return json.dumps(canonical, sort_keys=True, separators=(",", ":"))


def compute_entry_hash(canonical_json: str, previous_hash: str) -> str:
    """Compute sha256((canonical_json + previous_hash).encode()).hexdigest()."""
    payload = (canonical_json + previous_hash).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def get_latest_audit_hash(conn: sqlite3.Connection) -> str:
    """Return the entry_hash of the most recently inserted audit row, or GENESIS.

    Uses rowid DESC to find insertion-order-latest row (not timestamp-latest,
    which is ambiguous within the same second).

    Reads within the caller's transaction — sees uncommitted rows from the
    same connection, which is essential for building the chain within a
    single persist_evaluation() transaction.
    """
    row = conn.execute(
        "SELECT entry_hash FROM audit_log ORDER BY rowid DESC LIMIT 1"
    ).fetchone()
    if row is None or row[0] is None:
        return GENESIS_PREVIOUS_HASH
    return row[0]


def verify_audit_chain(conn: sqlite3.Connection) -> AuditChainVerificationResult:
    """Verify the integrity of the audit log hash chain.

    Processes rows in rowid ASC (physical insertion) order.
    Legacy rows with NULL entry_hash are skipped (pre-migration 005 records).
    Verification begins at the first hashed row and checks:
      1. previous_hash matches the prior hashed row's entry_hash (or GENESIS for first)
      2. entry_hash matches sha256(canonical_json + previous_hash)

    Returns AuditChainVerificationResult with valid=True if all hashed rows pass.
    checked_count counts only hashed rows (not skipped legacy rows).

    Possible failure_reason values:
      "missing_hash"          — entry_hash NULL on a non-legacy row (previous_hash not NULL)
      "previous_hash_mismatch" — chain link broken
      "entry_hash_mismatch"   — row content tampered
    """
    rows = conn.execute(
        "SELECT * FROM audit_log ORDER BY rowid ASC"
    ).fetchall()

    expected_previous = GENESIS_PREVIOUS_HASH
    checked = 0

    for row in rows:
        row_dict = dict(row)
        audit_id = row_dict["audit_id"]
        entry_hash = row_dict.get("entry_hash")
        previous_hash = row_dict.get("previous_hash")

        if entry_hash is None:
            if previous_hash is None:
                continue  # legacy pre-migration row — both NULLs, skip
            return AuditChainVerificationResult(
                valid=False,
                checked_count=checked,
                first_failure_audit_id=audit_id,
                failure_reason="missing_hash",
            )
        if previous_hash != expected_previous:
            return AuditChainVerificationResult(
                valid=False,
                checked_count=checked,
                first_failure_audit_id=audit_id,
                failure_reason="previous_hash_mismatch",
            )

        canonical = canonicalize_audit_row(row_dict)
        computed = compute_entry_hash(canonical, previous_hash)
        if computed != entry_hash:
            return AuditChainVerificationResult(
                valid=False,
                checked_count=checked,
                first_failure_audit_id=audit_id,
                failure_reason="entry_hash_mismatch",
            )

        expected_previous = entry_hash
        checked += 1

    return AuditChainVerificationResult(
        valid=True,
        checked_count=checked,
        first_failure_audit_id=None,
        failure_reason=None,
    )
