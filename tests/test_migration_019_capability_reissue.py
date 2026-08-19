"""Migration 019 preservation test.

Migration 019 widens the ``audit_log`` event_type vocabulary with
``approval_capability_reissued``. Like every audit_log rebuild it must preserve
the hash chain byte-for-byte.

It carries one hazard the earlier rebuild tests could not have: migration 016
deliberately wrote NULL into ``execution_id`` and ``hash_protocol_version`` for
the rows it copied, because those columns did not exist before it. 019 must do
the OPPOSITE and copy both verbatim — nulling ``hash_protocol_version`` would
silently reinterpret every protocol-v2 row as v1 and break verification for the
entire post-016 chain. These tests pin that difference explicitly, because
copying 016 as a template is the obvious way to write 019 and it would be wrong.
"""

from __future__ import annotations

import sqlite3

import pytest

from tests.linkage_support import persist_action_and_decision
from voscus.db.audit_hash import verify_audit_chain
from voscus.db.execution_service import ExecutionService
from voscus.db.store import (
    _MIGRATIONS_DIR,
    DatabaseError,
    append_audit_event,
    connect_db,
    create_escalation,
)

_MIGRATION = "019_audit_capability_reissue_event"

# Every immutable column, including the two 016 nulled.
_AUDIT_COLUMNS = [
    "audit_id", "action_id", "decision_id", "escalation_id", "execution_id",
    "event_type", "actor_type", "actor_id", "decision", "triggered_rules_json",
    "risk_scores_json", "blast_radius_json", "human_review_json",
    "metadata_json", "previous_hash", "entry_hash", "hash_protocol_version",
    "created_at",
]


def _apply_through(conn: sqlite3.Connection, last_stem: str) -> None:
    for path in sorted(_MIGRATIONS_DIR.glob("*.sql"), key=lambda p: p.name):
        if path.stem > last_stem:
            continue
        conn.executescript(path.read_text(encoding="utf-8"))
    conn.execute("PRAGMA foreign_keys = ON")


def _apply_single(conn: sqlite3.Connection, stem: str) -> None:
    conn.executescript((_MIGRATIONS_DIR / f"{stem}.sql").read_text(encoding="utf-8"))
    conn.execute("PRAGMA foreign_keys = ON")


def _snapshot(conn: sqlite3.Connection) -> list[tuple]:
    cols = ", ".join(_AUDIT_COLUMNS)
    return conn.execute(f"SELECT rowid, {cols} FROM audit_log ORDER BY rowid").fetchall()


@pytest.fixture(name="pre019")
def _pre019(tmp_path):
    """A database at the 018 state carrying a real, mixed-protocol audit chain."""
    conn = connect_db(str(tmp_path / "pre019.db"))
    _apply_through(conn, "018_approval_authorization")

    # Rows with no linkage requirement.
    for n in (1, 2, 3):
        append_audit_event(
            conn, event_type="policy_reloaded", actor_type="admin", actor_id="root",
            metadata={"n": n},
        )
    conn.commit()

    # A real execution, so audit_log.execution_id is genuinely populated on some
    # rows. A rebuild that nulls it would otherwise be invisible here.
    action_id, decision_id = persist_action_and_decision(conn, decision="ALLOW")
    with conn:
        ExecutionService(conn).create_execution_checked(
            action_id=action_id, decision_id=decision_id, approval_id=None,
            executor_type="test", executor_id="test", request_id="req_019",
            idempotency_key="idem-migration-019-old",
        )
    conn.commit()
    yield conn
    conn.close()


def test_migration_019_preserves_the_entire_chain(pre019):
    before = _snapshot(pre019)
    assert len(before) >= 4
    assert verify_audit_chain(pre019).valid is True

    _apply_single(pre019, _MIGRATION)
    pre019.commit()

    after = _snapshot(pre019)
    assert [row[0] for row in after] == [row[0] for row in before]  # rowid ordering
    assert after == before  # every column, byte-for-byte
    assert verify_audit_chain(pre019).valid is True


def test_migration_019_preserves_hash_protocol_version(pre019):
    """The specific way copying migration 016 as a template would break this."""
    before = pre019.execute(
        "SELECT audit_id, hash_protocol_version FROM audit_log ORDER BY rowid"
    ).fetchall()
    recorded = {v for _, v in before}
    assert recorded != {None}, "fixture must contain protocol-versioned rows"

    _apply_single(pre019, _MIGRATION)
    pre019.commit()

    after = pre019.execute(
        "SELECT audit_id, hash_protocol_version FROM audit_log ORDER BY rowid"
    ).fetchall()
    assert after == before


def test_migration_019_preserves_execution_id(pre019):
    before = pre019.execute(
        "SELECT audit_id, execution_id FROM audit_log "
        "WHERE execution_id IS NOT NULL ORDER BY rowid"
    ).fetchall()
    assert before, "fixture must contain rows carrying an execution_id"

    _apply_single(pre019, _MIGRATION)
    pre019.commit()

    after = pre019.execute(
        "SELECT audit_id, execution_id FROM audit_log "
        "WHERE execution_id IS NOT NULL ORDER BY rowid"
    ).fetchall()
    assert after == before


def test_the_new_event_type_is_rejected_before_019_and_accepted_after(pre019):
    """Both halves matter: the widened CHECK is the entire point of 019.

    ``append_audit_event`` screens against the Python vocabulary first, which
    already contains the new type, so what this exercises past that point is the
    SQL CHECK itself.
    """
    action_id, decision_id = persist_action_and_decision(pre019, decision="ESCALATE")
    with pre019:
        escalation_id = create_escalation(
            pre019, decision_id, role="admin", urgency="medium",
            policy_version="2026.06.09",
        )
        execution_id = ExecutionService(pre019).create_execution_checked(
            action_id=action_id, decision_id=decision_id, approval_id=escalation_id,
            executor_type="test", executor_id="test", request_id="req_new",
            idempotency_key="idem-migration-019-new",
        ).execution.execution_id
    pre019.commit()

    def append_reissue() -> None:
        append_audit_event(
            pre019, event_type="approval_capability_reissued", actor_type="system",
            actor_id="runtime", action_id=action_id, decision_id=decision_id,
            escalation_id=escalation_id, execution_id=execution_id,
            metadata={"audit_schema_version": "1.0"},
        )

    # BEFORE: the pre-019 CHECK does not know this event type.
    with pytest.raises(sqlite3.IntegrityError):
        with pre019:
            append_reissue()

    before = _snapshot(pre019)

    _apply_single(pre019, _MIGRATION)
    pre019.commit()

    # AFTER: it appends, and the chain still verifies across the new row.
    with pre019:
        append_reissue()
    assert verify_audit_chain(pre019).valid is True

    after = _snapshot(pre019)
    assert len(after) == len(before) + 1
    assert after[:-1] == before, "history must be untouched by the append"
    assert after[-1][_AUDIT_COLUMNS.index("event_type") + 1] == (
        "approval_capability_reissued"
    )


def test_reissue_event_requires_execution_id(pre019):
    """Stricter than consumption. An event that cannot name the execution it
    recovered is not reviewable, since the safety argument rests on that
    execution's status."""
    _apply_single(pre019, _MIGRATION)
    action_id, decision_id = persist_action_and_decision(pre019)
    with pytest.raises(DatabaseError):
        append_audit_event(
            pre019, event_type="approval_capability_reissued", actor_type="system",
            actor_id="runtime", action_id=action_id, decision_id=decision_id,
            escalation_id="esc_x",  # no execution_id
            metadata={"audit_schema_version": "1.0"},
        )
