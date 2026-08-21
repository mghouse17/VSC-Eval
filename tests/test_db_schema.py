"""Tests for the Voscus Core SQLite persistence layer (src/voscus/db/)."""

from __future__ import annotations

import inspect
import json
import sqlite3
from pathlib import Path
from uuid import UUID, uuid4

import pytest

import voscus.db.store as store_module
from tests.factories import make_action, make_blast_radius, make_risk_score
from voscus.db.store import (
    DatabaseError,
    append_audit_event,
    connect_db,
    create_escalation,
    initialize_db,
    record_action,
    record_decision,
    resolve_escalation,
)
from voscus.engine.decision_engine import DecisionResult
from voscus.engine.explanation_engine import Explanation, TriggeredRule
from voscus.engine.types import FinalDecision, PolicyDecision

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_SECOND_ACTION_ID = UUID("22222222-2222-4222-8222-222222222222")


def _make_decision_result(level: float = 0.1) -> DecisionResult:
    return DecisionResult(
        decision=FinalDecision.ALLOW,
        triggered_rules=("rule-1",),
        risk_scores=make_risk_score(level),
        blast_radius=make_blast_radius(),
        explanation="ok",
        policy_decision=PolicyDecision.ALLOW,
        risk_threshold_triggered=None,
        policy_version="2026.06.09",
    )


def _make_explanation() -> Explanation:
    return Explanation(
        triggered_rule=TriggeredRule(id="rule-1", name="rule-1", severity="high"),
        relevance="Test relevance",
        blast_radius_summary="Test blast radius summary",
        recommended_action="Do not proceed",
        narrative="Agent is testing. Decision: ALLOW.",
    )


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
def saved_action(conn):
    """Return (action_id: str, action: Action) with the action already in DB."""
    action = make_action()
    action_id = record_action(conn, action)
    return action_id, action


@pytest.fixture()
def saved_decision(conn, saved_action):
    """Return (decision_id: str, action_id: str) with decision already in DB."""
    action_id, _ = saved_action
    decision_id = record_decision(conn, action_id, _make_decision_result())
    return decision_id, action_id


@pytest.fixture()
def saved_escalation(conn, saved_decision):
    """Return (escalation_id, decision_id, action_id) with escalation already in DB."""
    decision_id, action_id = saved_decision
    escalation_id = create_escalation(conn, decision_id, role="admin", urgency="high")
    return escalation_id, decision_id, action_id


# ---------------------------------------------------------------------------
# 1. initialize_db — table creation
# ---------------------------------------------------------------------------

def test_initialize_db_creates_all_tables(conn):
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    ).fetchall()
    names = {r["name"] for r in rows}
    assert {"actions", "decisions", "escalations", "audit_log", "schema_migrations"} <= names


def test_initialize_db_creates_all_indexes(conn):
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'"
    ).fetchall()
    names = {r["name"] for r in rows}
    expected = {
        "idx_actions_agent_id", "idx_actions_timestamp", "idx_actions_action_type",
        "idx_actions_target_system", "idx_actions_created_at",
        "idx_decisions_action_id", "idx_decisions_decision", "idx_decisions_created_at",
        "idx_escalations_decision_id", "idx_escalations_status",
        "idx_escalations_urgency", "idx_escalations_created_at",
        "idx_audit_action_id", "idx_audit_decision_id", "idx_audit_event_type",
        "idx_audit_actor_id", "idx_audit_created_at",
    }
    assert expected <= names


def test_initialize_db_is_idempotent(conn):
    initialize_db(conn)
    initialize_db(conn)  # third call — must not raise


def test_initialize_db_records_migration_version(conn):
    row = conn.execute(
        "SELECT version FROM schema_migrations WHERE version = '001_initial'"
    ).fetchone()
    assert row is not None
    assert row["version"] == "001_initial"


def test_initialize_db_does_not_duplicate_migration_records(conn):
    initialize_db(conn)
    initialize_db(conn)
    count = conn.execute(
        "SELECT COUNT(*) AS n FROM schema_migrations WHERE version = '001_initial'"
    ).fetchone()["n"]
    assert count == 1


# ---------------------------------------------------------------------------
# 2. connect_db + FK enforcement
# ---------------------------------------------------------------------------

def test_connect_db_enables_foreign_keys():
    c = connect_db(":memory:")
    try:
        row = c.execute("PRAGMA foreign_keys").fetchone()
        assert row[0] == 1
    finally:
        c.close()


def test_connect_db_sets_row_factory():
    c = connect_db(":memory:")
    initialize_db(c)
    try:
        row = c.execute("SELECT COUNT(*) AS n FROM actions").fetchone()
        assert isinstance(row, sqlite3.Row)
    finally:
        c.close()


def test_foreign_keys_enforced_on_decisions(conn):
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            """
            INSERT INTO decisions
                (decision_id, action_id, decision,
                 triggered_rules_json, risk_scores_json, blast_radius_json)
            VALUES ('d1', 'nonexistent-action', 'ALLOW', '[]', '{}', '{}')
            """
        )


# ---------------------------------------------------------------------------
# 3. record_action
# ---------------------------------------------------------------------------

def test_record_action_inserts_row(conn, saved_action):
    action_id, action = saved_action
    row = conn.execute(
        "SELECT * FROM actions WHERE action_id = ?", (action_id,)
    ).fetchone()
    assert row is not None
    assert row["agent_id"] == action.agent_id
    assert row["action_type"] == action.action_type
    assert row["target_system"] == action.target_system
    assert row["target_resource"] == action.target_resource


def test_record_action_serializes_payload_deterministically(conn):
    action = make_action(payload={"z": 2, "a": 1})
    action_id = record_action(conn, action)
    row = conn.execute(
        "SELECT payload_json FROM actions WHERE action_id = ?", (action_id,)
    ).fetchone()
    assert row["payload_json"] == '{"a":1,"z":2}'


def test_record_action_returns_action_id_string(conn, saved_action):
    action_id, action = saved_action
    assert isinstance(action_id, str)
    assert action_id == str(action.id)


def test_record_action_duplicate_raises_integrity_error(conn, saved_action):
    _, action = saved_action
    with pytest.raises(sqlite3.IntegrityError):
        record_action(conn, action)


def test_record_action_non_action_raises_database_error(conn):
    with pytest.raises(DatabaseError):
        record_action(conn, {"agent_id": "x"})  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 4. record_decision
# ---------------------------------------------------------------------------

def test_record_decision_inserts_row(conn, saved_action):
    action_id, _ = saved_action
    decision_id = record_decision(conn, action_id, _make_decision_result())
    row = conn.execute(
        "SELECT * FROM decisions WHERE decision_id = ?", (decision_id,)
    ).fetchone()
    assert row is not None
    assert row["action_id"] == action_id
    assert row["decision"] == "ALLOW"


def test_record_decision_returns_uuid_string(conn, saved_action):
    action_id, _ = saved_action
    decision_id = record_decision(conn, action_id, _make_decision_result())
    assert isinstance(decision_id, str)
    UUID(decision_id)  # raises ValueError if not a valid UUID


def test_record_decision_fails_missing_action_id(conn):
    with pytest.raises(sqlite3.IntegrityError):
        record_decision(conn, "ghost-action-id", _make_decision_result())


def test_record_decision_stores_triggered_rules_json_as_array(conn, saved_decision):
    decision_id, _ = saved_decision
    row = conn.execute(
        "SELECT triggered_rules_json FROM decisions WHERE decision_id = ?",
        (decision_id,),
    ).fetchone()
    parsed = json.loads(row["triggered_rules_json"])
    assert isinstance(parsed, list)
    assert "rule-1" in parsed


def test_record_decision_stores_risk_scores_json(conn, saved_decision):
    decision_id, _ = saved_decision
    row = conn.execute(
        "SELECT risk_scores_json FROM decisions WHERE decision_id = ?",
        (decision_id,),
    ).fetchone()
    parsed = json.loads(row["risk_scores_json"])
    assert "security_risk" in parsed
    assert "overall_risk" in parsed


def test_record_decision_stores_blast_radius_json(conn, saved_decision):
    decision_id, _ = saved_decision
    row = conn.execute(
        "SELECT blast_radius_json FROM decisions WHERE decision_id = ?",
        (decision_id,),
    ).fetchone()
    parsed = json.loads(row["blast_radius_json"])
    assert "scope" in parsed
    assert "affected_systems" in parsed


def test_record_decision_stores_explanation_json_when_provided(conn, saved_action):
    action_id, _ = saved_action
    explanation = _make_explanation()
    decision_id = record_decision(conn, action_id, _make_decision_result(), explanation)
    row = conn.execute(
        "SELECT explanation_json FROM decisions WHERE decision_id = ?",
        (decision_id,),
    ).fetchone()
    assert row["explanation_json"] is not None
    parsed = json.loads(row["explanation_json"])
    assert "narrative" in parsed


def test_record_decision_stores_null_explanation_when_absent(conn, saved_decision):
    decision_id, _ = saved_decision
    row = conn.execute(
        "SELECT explanation_json FROM decisions WHERE decision_id = ?",
        (decision_id,),
    ).fetchone()
    assert row["explanation_json"] is None


def test_record_decision_validates_decision_result_type(conn, saved_action):
    action_id, _ = saved_action
    with pytest.raises(DatabaseError):
        record_decision(conn, action_id, "not-a-result")  # type: ignore[arg-type]


def test_two_decisions_same_action_allowed(conn, saved_action):
    action_id, _ = saved_action
    record_decision(conn, action_id, _make_decision_result())
    record_decision(conn, action_id, _make_decision_result())
    count = conn.execute(
        "SELECT COUNT(*) AS n FROM decisions WHERE action_id = ?", (action_id,)
    ).fetchone()["n"]
    assert count == 2


# ---------------------------------------------------------------------------
# 5. create_escalation
# ---------------------------------------------------------------------------

def test_create_escalation_inserts_pending_escalation(conn, saved_escalation):
    escalation_id, _, _ = saved_escalation
    row = conn.execute(
        "SELECT status FROM escalations WHERE escalation_id = ?", (escalation_id,)
    ).fetchone()
    assert row["status"] == "pending"


def test_create_escalation_returns_uuid_string(conn, saved_escalation):
    escalation_id, _, _ = saved_escalation
    assert isinstance(escalation_id, str)
    UUID(escalation_id)


def test_create_escalation_invalid_urgency_raises_database_error(conn, saved_decision):
    decision_id, _ = saved_decision
    with pytest.raises(DatabaseError, match="urgency"):
        create_escalation(conn, decision_id, role="admin", urgency="extreme")


def test_create_escalation_fails_missing_decision_id(conn):
    with pytest.raises(sqlite3.IntegrityError):
        create_escalation(conn, "ghost-decision-id", role="admin", urgency="high")


def test_create_escalation_emits_audit_event(conn, saved_escalation):
    escalation_id, _, action_id = saved_escalation
    rows = conn.execute(
        "SELECT event_type FROM audit_log WHERE action_id = ? AND event_type = 'escalation_created'",
        (action_id,),
    ).fetchall()
    assert len(rows) >= 1


# ---------------------------------------------------------------------------
# 6. CHECK constraints
# ---------------------------------------------------------------------------

def test_check_constraint_rejects_invalid_status(conn, saved_escalation):
    escalation_id, _, _ = saved_escalation
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "UPDATE escalations SET status = 'invalid' WHERE escalation_id = ?",
            (escalation_id,),
        )


def test_check_constraint_rejects_invalid_urgency(conn, saved_decision):
    decision_id, _ = saved_decision
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            """
            INSERT INTO escalations (escalation_id, decision_id, role, urgency, status)
            VALUES (?, ?, 'admin', 'extreme', 'pending')
            """,
            (str(uuid4()), decision_id),
        )


# ---------------------------------------------------------------------------
# 7. resolve_escalation
# ---------------------------------------------------------------------------

def test_resolve_escalation_updates_status_and_resolved_at(conn, saved_escalation):
    escalation_id, _, _ = saved_escalation
    resolve_escalation(conn, escalation_id, status="approved")
    row = conn.execute(
        "SELECT status, resolved_at FROM escalations WHERE escalation_id = ?",
        (escalation_id,),
    ).fetchone()
    assert row["status"] == "approved"
    assert row["resolved_at"] is not None


def test_resolve_escalation_invalid_status_raises_database_error(conn, saved_escalation):
    escalation_id, _, _ = saved_escalation
    with pytest.raises(DatabaseError, match="status"):
        resolve_escalation(conn, escalation_id, status="pending")


def test_resolve_escalation_prevents_double_resolve(conn, saved_escalation):
    escalation_id, _, _ = saved_escalation
    resolve_escalation(conn, escalation_id, status="approved")
    with pytest.raises(DatabaseError, match="already resolved"):
        resolve_escalation(conn, escalation_id, status="rejected")


def test_resolve_escalation_appends_audit_event_with_human_review(
    conn, saved_escalation
):
    escalation_id, _, action_id = saved_escalation
    resolve_escalation(
        conn,
        escalation_id,
        status="approved",
        human_review={"reviewer": "alice", "decision": "approved"},
    )
    rows = conn.execute(
        """
        SELECT human_review_json FROM audit_log
        WHERE action_id = ? AND event_type = 'escalation_resolved'
        """,
        (action_id,),
    ).fetchall()
    assert len(rows) >= 1
    parsed = json.loads(rows[0]["human_review_json"])
    assert parsed.get("reviewer") == "alice"


def test_resolve_escalation_no_audit_event_without_human_review(
    conn, saved_escalation
):
    escalation_id, _, action_id = saved_escalation
    resolve_escalation(conn, escalation_id, status="approved")
    rows = conn.execute(
        """
        SELECT audit_id FROM audit_log
        WHERE action_id = ? AND event_type = 'escalation_resolved'
        """,
        (action_id,),
    ).fetchall()
    assert len(rows) == 0


# ---------------------------------------------------------------------------
# 8. append_audit_event
# ---------------------------------------------------------------------------

def test_append_audit_event_inserts_record(conn, saved_action):
    action_id, _ = saved_action
    append_audit_event(
        conn,
        action_id=action_id,
        event_type="action_recorded",
        actor_type="system",
        actor_id="test-runner",
    )
    row = conn.execute(
        "SELECT event_type FROM audit_log WHERE action_id = ? AND event_type = 'action_recorded'",
        (action_id,),
    ).fetchone()
    assert row is not None


def test_append_audit_event_returns_audit_id_string(conn, saved_action):
    action_id, _ = saved_action
    audit_id = append_audit_event(
        conn,
        action_id=action_id,
        event_type="action_recorded",
        actor_type="system",
        actor_id="test-runner",
    )
    assert isinstance(audit_id, str)
    UUID(audit_id)


def test_append_audit_event_invalid_event_type_raises_database_error(
    conn, saved_action
):
    action_id, _ = saved_action
    with pytest.raises(DatabaseError, match="event_type"):
        append_audit_event(
            conn,
            action_id=action_id,
            event_type="made_up_event",
            actor_type="system",
            actor_id="test-runner",
        )


def test_append_audit_event_invalid_actor_type_raises_database_error(
    conn, saved_action
):
    action_id, _ = saved_action
    with pytest.raises(DatabaseError, match="actor_type"):
        append_audit_event(
            conn,
            action_id=action_id,
            event_type="action_recorded",
            actor_type="admni",  # typo
            actor_id="test-runner",
        )


def test_non_serializable_metadata_raises_database_error(conn, saved_action):
    action_id, _ = saved_action
    with pytest.raises(DatabaseError, match="JSON-serializable"):
        append_audit_event(
            conn,
            action_id=action_id,
            event_type="action_recorded",
            actor_type="system",
            actor_id="test-runner",
            metadata={"obj": object()},
        )


def test_querying_audit_log_by_action_id_works(conn, saved_action):
    action_id_a, _ = saved_action
    action_b = make_action(id=_SECOND_ACTION_ID)
    action_id_b = record_action(conn, action_b)
    append_audit_event(
        conn, action_id=action_id_a, event_type="action_recorded",
        actor_type="system", actor_id="runner",
    )
    append_audit_event(
        conn, action_id=action_id_a, event_type="action_recorded",
        actor_type="agent", actor_id="test-agent",
    )
    append_audit_event(
        conn, action_id=action_id_b, event_type="action_recorded",
        actor_type="system", actor_id="runner",
    )
    rows = conn.execute(
        "SELECT audit_id FROM audit_log WHERE action_id = ?", (action_id_a,)
    ).fetchall()
    assert len(rows) == 2


# ---------------------------------------------------------------------------
# 9. Deterministic JSON ordering
# ---------------------------------------------------------------------------

def test_payload_json_uses_sorted_keys(conn):
    action = make_action(payload={"z": 9, "a": 1, "m": 5})
    action_id = record_action(conn, action)
    row = conn.execute(
        "SELECT payload_json FROM actions WHERE action_id = ?", (action_id,)
    ).fetchone()
    assert row["payload_json"] == '{"a":1,"m":5,"z":9}'


def test_dumps_is_stable_across_insertion_orders():
    result_a = json.dumps({"b": 2, "a": 1}, sort_keys=True, separators=(",", ":"))
    result_b = json.dumps({"a": 1, "b": 2}, sort_keys=True, separators=(",", ":"))
    assert result_a == result_b
    assert result_a == '{"a":1,"b":2}'


# ---------------------------------------------------------------------------
# 10. Append-only enforcement
# ---------------------------------------------------------------------------

def test_audit_log_has_no_update_or_delete_functions():
    forbidden_prefixes = ("update_audit", "delete_audit")
    public_names = [
        name for name, obj in inspect.getmembers(store_module, inspect.isfunction)
        if not name.startswith("_")
    ]
    for name in public_names:
        assert not any(name.startswith(prefix) for prefix in forbidden_prefixes), (
            f"Found forbidden function {name!r} in store module"
        )


# ---------------------------------------------------------------------------
# 11. Audit chain linkage
# ---------------------------------------------------------------------------

def test_audit_chain_has_correct_fk_linkage(conn, saved_escalation):
    escalation_id, decision_id, action_id = saved_escalation
    resolve_escalation(
        conn,
        escalation_id,
        status="approved",
        human_review={"reviewer": "admin", "decision": "approved"},
    )
    rows = conn.execute(
        "SELECT * FROM audit_log WHERE action_id = ?", (action_id,)
    ).fetchall()
    assert len(rows) >= 2

    event_types = {r["event_type"] for r in rows}
    assert "escalation_created" in event_types
    assert "escalation_resolved" in event_types

    for row in rows:
        assert row["action_id"] == action_id
        assert row["decision_id"] == decision_id
        assert row["escalation_id"] == escalation_id

    resolved_rows = [r for r in rows if r["event_type"] == "escalation_resolved"]
    assert len(resolved_rows) == 1
    hr = json.loads(resolved_rows[0]["human_review_json"])
    assert hr.get("reviewer") == "admin"


# ---------------------------------------------------------------------------
# 12. Full governance flow
# ---------------------------------------------------------------------------

def test_full_governance_flow(conn):
    action = make_action()
    decision_result = _make_decision_result()
    explanation = _make_explanation()

    with conn:
        action_id = record_action(conn, action)
        decision_id = record_decision(conn, action_id, decision_result, explanation)
        escalation_id = create_escalation(conn, decision_id, role="admin", urgency="critical")
        resolve_escalation(
            conn,
            escalation_id,
            status="approved",
            human_review={"reviewer": "admin", "decision": "approved", "notes": "Looks good"},
        )
        append_audit_event(
            conn,
            action_id=action_id,
            decision_id=decision_id,
            event_type="decision_recorded",
            actor_type="system",
            actor_id="voscus-core",
        )

    # Verify actions
    a_row = conn.execute(
        "SELECT * FROM actions WHERE action_id = ?", (action_id,)
    ).fetchone()
    assert a_row is not None

    # Verify decisions
    d_row = conn.execute(
        "SELECT * FROM decisions WHERE decision_id = ?", (decision_id,)
    ).fetchone()
    assert d_row is not None
    assert d_row["action_id"] == action_id
    assert d_row["explanation_json"] is not None

    # Verify escalations
    e_row = conn.execute(
        "SELECT * FROM escalations WHERE escalation_id = ?", (escalation_id,)
    ).fetchone()
    assert e_row is not None
    assert e_row["status"] == "approved"
    assert e_row["resolved_at"] is not None

    # Verify audit_log has events
    audit_rows = conn.execute(
        "SELECT event_type FROM audit_log WHERE action_id = ?", (action_id,)
    ).fetchall()
    assert len(audit_rows) >= 3  # escalation_created + escalation_resolved + decision_recorded

    # Verify schema_migrations
    m_row = conn.execute(
        "SELECT version FROM schema_migrations WHERE version = '001_initial'"
    ).fetchone()
    assert m_row is not None


# ---------------------------------------------------------------------------
# 13. Decision Contract (Group B) — policy_version column
# ---------------------------------------------------------------------------


def test_decisions_table_has_policy_version_column(conn):
    cols = {
        row["name"]
        for row in conn.execute("PRAGMA table_info(decisions)").fetchall()
    }
    assert "policy_version" in cols


def test_actions_has_no_parent_action_id_column(conn):
    """Parentage lives in action_relationships and nowhere else.

    Absence is an architectural invariant, not an omission: a denormalized
    parent pointer would be a second truth with no tiebreaker, so a timeline
    and a detail view could disagree about the same Action
    (docs/phase2-scope.md 10.5).

    Every other assertion in this file is a SUBSET check (`<=` / `in`) and
    would not notice a column being added. This negative form is deliberate —
    a future reader may otherwise "optimize" the graph into a duplicate.
    """
    cols = {
        row["name"]
        for row in conn.execute("PRAGMA table_info(actions)").fetchall()
    }
    assert "parent_action_id" not in cols
    assert "parent_id" not in cols
    # And no other table smuggles one in either.
    for table in ("decisions", "executions"):
        other = {
            row["name"]
            for row in conn.execute(
                f"PRAGMA table_info({table})"  # nosec B608 - fixed names
            ).fetchall()
        }
        assert "parent_action_id" not in other, table


def test_actions_has_the_initiated_by_column(conn):
    """Origin provenance is a queryable column, not only audit metadata —
    10.4's rationale is provenance queryable without parsing free-form logs."""
    cols = {
        row["name"]
        for row in conn.execute("PRAGMA table_info(actions)").fetchall()
    }
    assert "initiated_by" in cols


# ---------------------------------------------------------------------------
# 14. Audit Hash Chain (migration 005)
# ---------------------------------------------------------------------------


def test_audit_log_has_previous_hash_and_entry_hash_columns(conn):
    cols = {row["name"] for row in conn.execute("PRAGMA table_info(audit_log)").fetchall()}
    assert "previous_hash" in cols
    assert "entry_hash" in cols


def test_audit_log_action_id_is_nullable(conn):
    col = next(
        r for r in conn.execute("PRAGMA table_info(audit_log)").fetchall()
        if r["name"] == "action_id"
    )
    assert col["notnull"] == 0, "action_id must be nullable after migration 005"


# ---------------------------------------------------------------------------
# Canonical-schema drift guard (F-06)
# ---------------------------------------------------------------------------


def test_no_canonical_schema_sql_outside_migrations():
    """The runnable schema lives ONLY in src/voscus/db/migrations/*.sql.

    A stale hand-maintained src/voscus/db/schema.sql previously drifted from the
    migrations (missing policy_version and the audit hash-chain columns). It was
    removed: the migrations are the single runnable source of truth and
    docs/database.md is the human-readable reference. This guard fails if any
    non-migration .sql file is re-added directly under src/voscus/db/, so that
    third representation cannot silently come back.
    """
    db_dir = Path(store_module.__file__).parent
    stray = sorted(p.name for p in db_dir.glob("*.sql"))
    assert stray == [], (
        "Canonical schema belongs in migrations/ (runnable) and docs/database.md "
        f"(reference). Remove stray SQL under src/voscus/db/: {stray}"
    )
