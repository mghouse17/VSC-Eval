"""Tests for the audit log hash chain (audit_hash.py and migration 005)."""

from __future__ import annotations

import hashlib
import json
import sqlite3

import pytest

from tests.factories import make_action, make_blast_radius, make_risk_score
from voscus.db.audit_hash import (
    GENESIS_PREVIOUS_HASH,
    AuditChainVerificationResult,
    canonicalize_audit_row,
    compute_entry_hash,
    get_latest_audit_hash,
    verify_audit_chain,
)
from voscus.db.store import (
    append_audit_event,
    connect_db,
    initialize_db,
    record_action,
)
from voscus.db.service import DatabaseService
from voscus.engine.decision_engine import DecisionResult
from voscus.engine.types import FinalDecision, PolicyDecision



# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def conn():
    c = connect_db(":memory:")
    initialize_db(c)
    yield c
    c.close()


@pytest.fixture()
def svc(conn) -> DatabaseService:
    return DatabaseService(conn)


@pytest.fixture()
def saved_action(conn, svc):
    action = make_action(agent_id="test-agent")
    with conn:
        action_id = record_action(conn, action)
    return action_id, action


# ---------------------------------------------------------------------------
# Unit tests for hash functions
# ---------------------------------------------------------------------------


def test_genesis_previous_hash_constant():
    assert GENESIS_PREVIOUS_HASH == "GENESIS"


def test_canonicalize_audit_row_is_deterministic():
    row = {
        "audit_id": "a1",
        "action_id": "b1",
        "decision_id": None,
        "escalation_id": None,
        "event_type": "action_recorded",
        "actor_type": "agent",
        "actor_id": "bot",
        "decision": None,
        "triggered_rules_json": None,
        "risk_scores_json": None,
        "blast_radius_json": None,
        "human_review_json": None,
        "metadata_json": '{"key":"value"}',
        "created_at": "2026-07-04 12:00:00",
    }
    result1 = canonicalize_audit_row(row)
    result2 = canonicalize_audit_row(dict(row))
    assert result1 == result2
    parsed = json.loads(result1)
    assert parsed["audit_id"] == "a1"
    assert parsed["created_at"] == "2026-07-04 12:00:00"


def test_compute_entry_hash_matches_manual_sha256():
    canonical = '{"audit_id":"x"}'
    previous = "GENESIS"
    expected = hashlib.sha256((canonical + previous).encode("utf-8")).hexdigest()
    assert compute_entry_hash(canonical, previous) == expected


def test_compute_entry_hash_changes_when_canonical_changes():
    h1 = compute_entry_hash('{"audit_id":"a"}', "GENESIS")
    h2 = compute_entry_hash('{"audit_id":"b"}', "GENESIS")
    assert h1 != h2


def test_compute_entry_hash_changes_when_previous_changes():
    h1 = compute_entry_hash('{"audit_id":"a"}', "GENESIS")
    h2 = compute_entry_hash('{"audit_id":"a"}', "not-genesis")
    assert h1 != h2


# ---------------------------------------------------------------------------
# Schema tests
# ---------------------------------------------------------------------------


def test_audit_log_has_previous_hash_and_entry_hash_columns(conn):
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(audit_log)").fetchall()}
    assert "previous_hash" in cols
    assert "entry_hash" in cols


def test_audit_log_action_id_is_nullable(conn):
    col = next(
        r for r in conn.execute("PRAGMA table_info(audit_log)").fetchall()
        if r["name"] == "action_id"
    )
    assert col["notnull"] == 0, "action_id must be nullable after migration 005"


# ---------------------------------------------------------------------------
# Insert-and-read hash chain tests
# ---------------------------------------------------------------------------


def test_append_audit_event_populates_hashes(conn, saved_action):
    action_id, _ = saved_action
    with conn:
        append_audit_event(
            conn,
            action_id=action_id,
            event_type="action_recorded",
            actor_type="agent",
            actor_id="bot",
        )
    row = conn.execute("SELECT * FROM audit_log ORDER BY rowid ASC LIMIT 1").fetchone()
    assert row is not None
    assert row["previous_hash"] == GENESIS_PREVIOUS_HASH
    assert row["entry_hash"] is not None
    assert len(row["entry_hash"]) == 64  # sha256 hex


def test_second_audit_event_chains_to_first(conn, saved_action):
    action_id, _ = saved_action
    with conn:
        append_audit_event(
            conn, action_id=action_id, event_type="action_recorded",
            actor_type="agent", actor_id="bot",
        )
        append_audit_event(
            conn, action_id=action_id, event_type="action_recorded",
            actor_type="agent", actor_id="bot",
        )
    rows = conn.execute("SELECT * FROM audit_log ORDER BY rowid ASC").fetchall()
    assert len(rows) == 2
    assert rows[1]["previous_hash"] == rows[0]["entry_hash"]


def test_policy_reloaded_event_has_null_action_id(conn):
    with conn:
        append_audit_event(
            conn,
            action_id=None,
            event_type="policy_reloaded",
            actor_type="admin",
            actor_id="admin",
            metadata={"old_policy_version": "1.0", "new_policy_version": "1.1"},
        )
    row = conn.execute("SELECT * FROM audit_log WHERE event_type = 'policy_reloaded'").fetchone()
    assert row is not None
    assert row["action_id"] is None
    assert row["entry_hash"] is not None


def test_get_latest_audit_hash_returns_genesis_for_empty_db(conn):
    assert get_latest_audit_hash(conn) == GENESIS_PREVIOUS_HASH


def test_get_latest_audit_hash_returns_entry_hash_of_last_row(conn, saved_action):
    action_id, _ = saved_action
    with conn:
        append_audit_event(
            conn, action_id=action_id, event_type="action_recorded",
            actor_type="agent", actor_id="bot",
        )
    row = conn.execute("SELECT entry_hash FROM audit_log ORDER BY rowid DESC LIMIT 1").fetchone()
    assert get_latest_audit_hash(conn) == row["entry_hash"]


# ---------------------------------------------------------------------------
# verify_audit_chain tests
# ---------------------------------------------------------------------------


def test_verify_audit_chain_empty_db_is_valid(conn):
    result = verify_audit_chain(conn)
    assert result.valid is True
    assert result.checked_count == 0
    assert result.first_failure_audit_id is None
    assert result.failure_reason is None


def test_verify_audit_chain_valid_for_clean_log(conn, saved_action):
    action_id, _ = saved_action
    with conn:
        append_audit_event(
            conn, action_id=action_id, event_type="action_recorded",
            actor_type="agent", actor_id="bot",
        )
        append_audit_event(
            conn, action_id=action_id, event_type="action_recorded",
            actor_type="agent", actor_id="bot",
        )
    result = verify_audit_chain(conn)
    assert result.valid is True
    assert result.checked_count == 2


def test_verify_audit_chain_skips_legacy_null_hash_rows(conn, saved_action):
    """Option A: legacy rows (NULL entry_hash) are skipped, not treated as failures."""
    action_id, _ = saved_action
    # Drop triggers to insert a legacy row without hashes
    conn.executescript("DROP TRIGGER IF EXISTS prevent_audit_log_update;")
    conn.execute(
        """
        INSERT INTO audit_log
            (audit_id, action_id, event_type, actor_type, actor_id,
             previous_hash, entry_hash, created_at)
        VALUES ('legacy-1', ?, 'action_recorded', 'agent', 'bot',
                NULL, NULL, '2026-01-01 00:00:00')
        """,
        (action_id,),
    )
    conn.commit()
    result = verify_audit_chain(conn)
    assert result.valid is True
    assert result.checked_count == 0  # legacy row skipped


def test_verify_audit_chain_detects_entry_hash_mismatch(conn, saved_action):
    action_id, _ = saved_action
    with conn:
        append_audit_event(
            conn, action_id=action_id, event_type="action_recorded",
            actor_type="agent", actor_id="honest",
        )
    audit_id = conn.execute("SELECT audit_id FROM audit_log").fetchone()["audit_id"]

    # Drop UPDATE trigger to simulate direct DB tampering
    conn.executescript("DROP TRIGGER IF EXISTS prevent_audit_log_update;")
    conn.execute("UPDATE audit_log SET actor_id = 'attacker' WHERE audit_id = ?", (audit_id,))
    conn.commit()

    result = verify_audit_chain(conn)
    assert result.valid is False
    assert result.failure_reason == "entry_hash_mismatch"
    assert result.first_failure_audit_id == audit_id
    assert result.checked_count == 0


def test_verify_audit_chain_detects_previous_hash_break(conn, saved_action):
    action_id, _ = saved_action
    with conn:
        append_audit_event(
            conn, action_id=action_id, event_type="action_recorded",
            actor_type="agent", actor_id="bot",
        )
        append_audit_event(
            conn, action_id=action_id, event_type="action_recorded",
            actor_type="agent", actor_id="bot",
        )
    second_audit_id = conn.execute(
        "SELECT audit_id FROM audit_log ORDER BY rowid DESC LIMIT 1"
    ).fetchone()["audit_id"]

    conn.executescript("DROP TRIGGER IF EXISTS prevent_audit_log_update;")
    conn.execute(
        "UPDATE audit_log SET previous_hash = 'forged' WHERE audit_id = ?",
        (second_audit_id,),
    )
    conn.commit()

    result = verify_audit_chain(conn)
    assert result.valid is False
    assert result.failure_reason == "previous_hash_mismatch"
    assert result.first_failure_audit_id == second_audit_id
    assert result.checked_count == 1  # first row verified OK, second fails


def test_verify_audit_chain_valid_after_multiple_events(conn, svc):
    """Chain remains valid after multiple events via log_action and log_decision."""
    action = make_action(agent_id="test-agent")
    action_id = svc.log_action(action)

    decision_result = DecisionResult(
        decision=FinalDecision.ALLOW,
        triggered_rules=("rule-1",),
        risk_scores=make_risk_score(0.1),
        blast_radius=make_blast_radius(),
        explanation="ok",
        policy_decision=PolicyDecision.ALLOW,
        risk_threshold_triggered=None,
        policy_version="2026.07.04",
    )
    svc.log_decision(action_id, decision_result)

    result = verify_audit_chain(conn)
    assert result.valid is True
    assert result.checked_count == 2  # action_recorded + decision_recorded


def test_hash_protocol_version_constant():
    """Migration 016 added execution_id to the hashed field set → protocol 2.

    Bumping this constant is the deliberate signal that the canonical field list
    changed. v1 rows written before 016 remain verifiable; see
    tests/test_audit_protocol_v2.py.
    """
    from voscus.db.audit_hash import HASH_PROTOCOL_VERSION
    assert HASH_PROTOCOL_VERSION == 2


def test_verify_audit_chain_detects_missing_hash(conn, saved_action):
    """entry_hash tampered to NULL on a post-migration row is detected as missing_hash."""
    action_id, _ = saved_action
    with conn:
        append_audit_event(
            conn, action_id=action_id, event_type="action_recorded",
            actor_type="agent", actor_id="bot",
        )
    audit_id = conn.execute("SELECT audit_id FROM audit_log").fetchone()["audit_id"]

    conn.executescript("DROP TRIGGER IF EXISTS prevent_audit_log_update;")
    conn.execute("UPDATE audit_log SET entry_hash = NULL WHERE audit_id = ?", (audit_id,))
    conn.commit()

    result = verify_audit_chain(conn)
    assert result.valid is False
    assert result.failure_reason == "missing_hash"
    assert result.first_failure_audit_id == audit_id
