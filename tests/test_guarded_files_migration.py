"""Migration 010 preservation test (R35).

Applies migrations 001–009, populates a real hash-chained audit_log, then applies
ONLY migration 010 and asserts the entire historical record (row count, ordering,
and every immutable column) is preserved byte-for-byte and the chain still
verifies — and that a new guarded_fs event can be appended and verified.
"""

from __future__ import annotations

import sqlite3

from tests.linkage_support import persist_action_and_decision
from voscus.db.audit_hash import verify_audit_chain
from voscus.db.store import _MIGRATIONS_DIR, append_audit_event, connect_db

_AUDIT_COLUMNS = [
    "audit_id", "action_id", "decision_id", "escalation_id", "event_type",
    "actor_type", "actor_id", "decision", "triggered_rules_json",
    "risk_scores_json", "blast_radius_json", "human_review_json",
    "metadata_json", "previous_hash", "entry_hash", "created_at",
]


def _apply_migrations_through(conn: sqlite3.Connection, last_stem: str) -> None:
    """Apply every migration whose stem is <= last_stem (lexicographic)."""
    for path in sorted(_MIGRATIONS_DIR.glob("*.sql"), key=lambda p: p.name):
        if path.stem > last_stem:
            continue
        conn.executescript(path.read_text(encoding="utf-8"))
    conn.execute("PRAGMA foreign_keys = ON")


def _apply_single_migration(conn: sqlite3.Connection, stem: str) -> None:
    path = _MIGRATIONS_DIR / f"{stem}.sql"
    conn.executescript(path.read_text(encoding="utf-8"))
    conn.execute("PRAGMA foreign_keys = ON")


def _snapshot(conn: sqlite3.Connection) -> list[tuple]:
    cols = ", ".join(_AUDIT_COLUMNS)
    return conn.execute(
        f"SELECT rowid, {cols} FROM audit_log ORDER BY rowid"
    ).fetchall()


def test_migration_010_preserves_entire_history():
    conn = connect_db(":memory:")
    _apply_migrations_through(conn, "009_audit_execution_events")

    # Populate a real hash-chained audit trail on the 009-state DB.
    # Filler rows must satisfy audit_linkage.AUDIT_LINKAGE: action_recorded and
    # decision_recorded require their linkage ids, and this fixture has no
    # canonical action. policy_reloaded requires none, which is what this test
    # needs — its subject is history preservation across migration 010, not the
    # event vocabulary.
    for n in (1, 2, 3):
        append_audit_event(
            conn, event_type="policy_reloaded", actor_type="admin", actor_id="root",
            metadata={"n": n},
        )
    conn.commit()

    before = _snapshot(conn)
    assert len(before) == 3
    assert verify_audit_chain(conn).valid is True

    # Apply ONLY migration 010.
    _apply_single_migration(conn, "010_audit_guarded_fs_events")
    conn.commit()

    after = _snapshot(conn)

    # Row count, ordering, and every column value are unchanged.
    assert len(after) == len(before)
    assert [row[0] for row in after] == [row[0] for row in before]  # rowid ordering
    assert after == before  # every column, byte-for-byte

    # Chain still verifies, and the new event type now appends and verifies.
    assert verify_audit_chain(conn).valid is True
    version_rows = {
        r[0] for r in conn.execute("SELECT version FROM schema_migrations").fetchall()
    }
    assert "010_audit_guarded_fs_events" in version_rows

    # guarded_fs_evaluated fires after persistence, so the linkage matrix
    # requires its ids. Real rows rather than placeholders: audit_log has
    # foreign keys to actions/decisions.
    action_id, decision_id = persist_action_and_decision(conn)
    append_audit_event(
        conn, event_type="guarded_fs_evaluated", actor_type="agent", actor_id="a1",
        action_id=action_id, decision_id=decision_id,
        metadata={"stage": "evaluated"},
    )
    conn.commit()
    result = verify_audit_chain(conn)
    assert result.valid is True
    assert result.checked_count == 4


def test_migration_010_is_idempotent_via_initialize_db():
    # Full initialize_db (which applies 010) leaves a valid, appendable chain.
    from voscus.db.store import initialize_db  # noqa: PLC0415

    conn = connect_db(":memory:")
    initialize_db(conn)
    initialize_db(conn)  # second call is a no-op (idempotent)
    action_id, decision_id = persist_action_and_decision(conn)
    append_audit_event(
        conn, event_type="guarded_fs_executed", actor_type="system", actor_id="x",
        action_id=action_id, decision_id=decision_id, metadata={},
    )
    conn.commit()
    assert verify_audit_chain(conn).valid is True
