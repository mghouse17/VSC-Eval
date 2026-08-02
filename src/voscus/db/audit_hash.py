"""Hash-chain tamper-evidence for the Voscus audit trail.

Hash Protocol Version: 2 (current). Version 1 rows remain verifiable.

Formula (applied per row at INSERT time, inside the caller's transaction):
    entry_hash = sha256((canonical_row_json + previous_hash).encode("utf-8")).hexdigest()

canonical_row_json is json.dumps with sort_keys=True, separators=(",", ":") over the
canonical field list FOR THAT ROW'S PROTOCOL VERSION. The list is immutable per
version: adding, removing, or reordering fields changes the hash format and requires
a new version plus a schema migration.

    v1 — the original 14 fields.
    v2 — the v1 fields plus ``execution_id``, which migration 016 promoted from
         metadata_json to a real indexed column so an operation can be
         relationally reconstructed.

Verification dispatches PER ROW on the stored ``hash_protocol_version``: NULL or 1
selects the v1 field list, 2 selects v2. Migration 016 copies pre-existing rows with
a NULL version and their original previous_hash/entry_hash byte-for-byte, so the
chain stays continuously verifiable across the boundary without ever being
rewritten. An UNKNOWN version is a verification FAILURE, never a silent fallback to
v1 — a tampered version field must not be able to select a weaker field list.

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

# The version stamped on NEW rows. Rows written before migration 016 carry NULL
# and are verified under v1.
HASH_PROTOCOL_VERSION: Final[int] = 2

_CANONICAL_FIELDS_V1: Final[tuple[str, ...]] = (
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

# v2 = v1 + execution_id (migration 016). Appended rather than inserted so the
# relationship between the two lists stays obvious; ordering within the tuple does
# not affect the hash because canonicalization sorts keys, but the SET of fields
# does.
_CANONICAL_FIELDS_V2: Final[tuple[str, ...]] = _CANONICAL_FIELDS_V1 + ("execution_id",)

_CANONICAL_FIELDS_BY_VERSION: Final[dict[int, tuple[str, ...]]] = {
    1: _CANONICAL_FIELDS_V1,
    2: _CANONICAL_FIELDS_V2,
}

# Retained under its original name: external callers and tests import this.
_CANONICAL_FIELDS: Final[tuple[str, ...]] = _CANONICAL_FIELDS_V1


class UnknownHashProtocolError(ValueError):
    """A row declares a hash protocol version this build cannot verify."""


def resolve_protocol_version(row: dict[str, Any]) -> int:
    """Return the protocol version governing ``row``.

    A missing or NULL column means the row predates migration 016 and is v1.
    Anything not in the known set raises rather than falling back — a tampered
    version field must not be able to select a different field list.
    """
    raw = row.get("hash_protocol_version")
    if raw is None:
        return 1
    try:
        version = int(raw)
    except (TypeError, ValueError) as exc:
        raise UnknownHashProtocolError(
            f"unrecognized hash_protocol_version {raw!r}"
        ) from exc
    if version not in _CANONICAL_FIELDS_BY_VERSION:
        raise UnknownHashProtocolError(
            f"unrecognized hash_protocol_version {version!r}"
        )
    return version


@dataclass(frozen=True)
class AuditChainVerificationResult:
    """Result of a full audit chain verification pass."""

    valid: bool
    checked_count: int
    first_failure_audit_id: str | None
    failure_reason: str | None


def canonicalize_audit_row(row: dict[str, Any], *, version: int | None = None) -> str:
    """Produce a deterministic JSON string from the row's canonical fields.

    ``version`` defaults to the row's own ``hash_protocol_version`` (NULL => 1),
    so a caller verifying a mixed-version chain does not have to dispatch itself.
    """
    if version is None:
        version = resolve_protocol_version(row)
    fields = _CANONICAL_FIELDS_BY_VERSION[version]
    canonical = {field: row.get(field) for field in fields}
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
      "unknown_hash_protocol_version" — the row declares a version this build
                                cannot verify (including a tampered version field)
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

        try:
            canonical = canonicalize_audit_row(row_dict)
        except UnknownHashProtocolError:
            return AuditChainVerificationResult(
                valid=False,
                checked_count=checked,
                first_failure_audit_id=audit_id,
                failure_reason="unknown_hash_protocol_version",
            )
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
