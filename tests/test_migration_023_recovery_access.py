"""Migration 023 widens recovery audit vocabulary without rewriting history."""

from __future__ import annotations

import sqlite3

import pytest

from voscus.db.audit_hash import verify_audit_chain
from voscus.db.store import _MIGRATIONS_DIR, append_audit_event, connect_db

_MIGRATION = "023_audit_recovery_access"
_COLUMNS = (
    "audit_id, action_id, decision_id, escalation_id, execution_id, event_type, "
    "actor_type, actor_id, decision, triggered_rules_json, risk_scores_json, "
    "blast_radius_json, human_review_json, metadata_json, previous_hash, "
    "entry_hash, hash_protocol_version, created_at"
)


def _apply_through(conn, last_stem):
    for path in sorted(_MIGRATIONS_DIR.glob("*.sql"), key=lambda item: item.name):
        if path.stem <= last_stem:
            conn.executescript(path.read_text(encoding="utf-8"))
    conn.execute("PRAGMA foreign_keys = ON")


def _apply_023(conn):
    conn.executescript(
        (_MIGRATIONS_DIR / f"{_MIGRATION}.sql").read_text(encoding="utf-8")
    )
    conn.execute("PRAGMA foreign_keys = ON")


@pytest.fixture(name="pre023")
def _pre023(tmp_path):
    conn = connect_db(str(tmp_path / "pre023.db"))
    _apply_through(conn, "022_github_gateway_unknown")
    with conn:
        append_audit_event(
            conn, event_type="policy_reloaded", actor_type="admin",
            actor_id="operator", metadata={"generation": 1},
        )
    yield conn
    conn.close()


def test_migration_023_preserves_hash_chain_and_every_column(pre023):
    before = pre023.execute(
        f"SELECT rowid, {_COLUMNS} FROM audit_log ORDER BY rowid"
    ).fetchall()
    assert verify_audit_chain(pre023).valid is True
    _apply_023(pre023)
    after = pre023.execute(
        f"SELECT rowid, {_COLUMNS} FROM audit_log ORDER BY rowid"
    ).fetchall()
    assert after == before
    assert verify_audit_chain(pre023).valid is True


def test_recovery_access_event_rejected_before_and_accepted_after_023(pre023):
    def append_access():
        append_audit_event(
            pre023, event_type="recovery_operations_listed", actor_type="admin",
            actor_id="operator-alice",
            metadata={"principal_id": "agent-1", "project_scope": "__default__"},
        )

    with pytest.raises(sqlite3.IntegrityError):
        with pre023:
            append_access()
    _apply_023(pre023)
    with pre023:
        append_access()
    assert verify_audit_chain(pre023).valid is True
