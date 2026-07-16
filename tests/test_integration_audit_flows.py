"""Audit end-to-end integration tests (Task 4.6).

One database receives all three Tier-B golden GitHub events (BLOCK,
ESCALATE, ALLOW) through the real pipeline; the audit trail is then read,
filtered, and chain-verified through the actual service and CLI. A
controlled tamper (hash-covered column modified with the append-only
trigger restored afterwards) must fail verification closed.
"""

from __future__ import annotations

import json
import sqlite3

import pytest

from tests.integration_support import (
    AUTH_FILE_PATH,
    BENIGN_FILE_PATHS,
    INTEGRATION_POLICY_PATH,
    SECRET_METADATA_FILE_PATH,
    make_file_db,
    make_push_payload,
    process_github_event,
    run_cli,
    tamper_hash_covered_column,
)
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db, is_schema_current
from voscus.policy_provider import PolicyProvider

pytestmark = pytest.mark.integration


@pytest.fixture(name="policy_set", scope="module")
def _policy_set():
    return PolicyProvider.from_file(INTEGRATION_POLICY_PATH).get()


@pytest.fixture(name="db_path")
def _db_path(tmp_path):
    return make_file_db(tmp_path)


@pytest.fixture(name="svc")
def _svc(db_path):
    conn = connect_db(str(db_path))
    service = DatabaseService(conn)
    yield service
    conn.close()


@pytest.fixture(name="golden_events")
def _golden_events(svc, policy_set):
    """All three golden events, processed in order: BLOCK, ESCALATE, ALLOW."""
    blocked = process_github_event(
        svc,
        policy_set,
        payload=make_push_payload(modified=(SECRET_METADATA_FILE_PATH,)),
        delivery_id="int-audit-block-1",
    )
    escalated = process_github_event(
        svc,
        policy_set,
        payload=make_push_payload(modified=(AUTH_FILE_PATH,)),
        delivery_id="int-audit-escalate-1",
    )
    allowed = process_github_event(
        svc,
        policy_set,
        payload=make_push_payload(modified=BENIGN_FILE_PATHS),
        delivery_id="int-audit-allow-1",
    )
    return blocked, escalated, allowed


def _audit_json(capsys, db_path, *extra):
    code, out, err = run_cli(
        capsys, ["audit", "log", "--json", *extra, "--db", str(db_path)]
    )
    assert code == 0, err
    return json.loads(out)


def test_audit_contains_all_pipeline_decisions(golden_events, db_path, capsys):
    records = _audit_json(capsys, db_path)
    decisions = {
        r["decision"] for r in records if r["event_type"] == "decision_recorded"
    }
    assert decisions == {"BLOCK", "ESCALATE", "ALLOW"}


def test_audit_filters_by_agent(golden_events, db_path, capsys):
    records = _audit_json(capsys, db_path, "--agent", "octocat")
    assert records
    assert all(r["agent_id"] == "octocat" for r in records)

    code, out, _ = run_cli(
        capsys, ["audit", "log", "--agent", "nobody", "--db", str(db_path)]
    )
    assert code == 0
    assert "No audit records found." in out


def test_audit_filters_by_action_type_and_decision(golden_events, db_path, capsys):
    _, escalated, _ = golden_events
    records = _audit_json(
        capsys, db_path, "--action-type", "code_write", "--decision", "ESCALATE"
    )
    assert records
    # The canonical-vocabulary filter returns only the escalated decision.
    assert all(r["decision"] == "ESCALATE" for r in records)
    assert any(r["decision_id"] == escalated.decision_id for r in records)


def test_audit_lists_in_reverse_chain_order(golden_events, db_path, capsys):
    """Newest-first listing: decision events appear in reverse processing order."""
    records = _audit_json(capsys, db_path)
    decision_sequence = [
        r["decision"] for r in records if r["event_type"] == "decision_recorded"
    ]
    # Processing order was BLOCK, ESCALATE, ALLOW — listed newest first.
    assert decision_sequence == ["ALLOW", "ESCALATE", "BLOCK"]


def test_service_verify_detects_tampered_hash_covered_column(golden_events, svc):
    tampered_id = tamper_hash_covered_column(svc.connection)
    verification = svc.verify_audit_chain()
    assert verification.valid is False
    assert verification.failure_reason == "entry_hash_mismatch"
    assert verification.first_failure_audit_id == tampered_id


def test_cli_verify_fails_closed_on_tampered_row(golden_events, db_path, svc, capsys):
    tamper_hash_covered_column(svc.connection)
    code, out, err = run_cli(capsys, ["audit", "log", "--verify", "--db", str(db_path)])
    assert code == 1
    # Sanitized failure: no exception class names, no record contents.
    assert "audit chain verification failed" in err
    assert "sqlite3" not in err
    assert "Audit chain: valid" not in out
    # Verification runs before listing — no records are emitted as verified.
    assert "decision_recorded" not in out


def test_tamper_recipe_leaves_append_only_protection_intact(golden_events, svc):
    """The tamper helper breaks only the hash chain, never the schema gate.

    Proves the CLI failure above is chain-based: after tampering, the schema
    is still current (the CLI's fail-closed gate passes) and the append-only
    trigger still rejects direct updates.
    """
    tamper_hash_covered_column(svc.connection)
    assert is_schema_current(svc.connection) is True
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        svc.connection.execute("UPDATE audit_log SET actor_id = 'eve'")
