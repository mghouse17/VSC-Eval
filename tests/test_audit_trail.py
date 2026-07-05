"""Tests for the first-class audit trail in DatabaseService."""

from __future__ import annotations

import json
import sqlite3
from unittest.mock import patch
from uuid import uuid4

import pytest

from tests.factories import make_action, make_blast_radius, make_risk_score
from voscus.db.service import DatabaseService
from voscus.db.store import (
    DatabaseError,
    append_audit_event,
    connect_db,
    initialize_db,
    record_action,
    record_decision,
)
from voscus.engine.decision_engine import DecisionResult
from voscus.engine.explanation_engine import Explanation, TriggeredRule
from voscus.engine.types import FinalDecision, PolicyDecision

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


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
        blast_radius_summary="Test blast radius",
        recommended_action="Proceed with caution",
        narrative="Agent is testing. Decision: ALLOW.",
    )


def _audit_rows(conn, **filters) -> list[dict]:
    """Return audit_log rows matching all supplied column=value filters."""
    where = " AND ".join(f"{k} = ?" for k in filters)
    sql = "SELECT * FROM audit_log"
    if where:
        sql += " WHERE " + where
    sql += " ORDER BY created_at ASC, audit_id ASC"
    return [dict(r) for r in conn.execute(sql, list(filters.values())).fetchall()]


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
def saved_action(svc):
    action = make_action()
    action_id = svc.log_action(action)
    return action_id, action


@pytest.fixture()
def saved_decision(svc, saved_action):
    action_id, _ = saved_action
    decision_id = svc.log_decision(action_id, _make_decision_result())
    return decision_id, action_id


@pytest.fixture()
def saved_escalation(svc, saved_decision):
    decision_id, action_id = saved_decision
    escalation_id = svc.log_escalation(decision_id, role="admin", urgency="high")
    return escalation_id, decision_id, action_id


# ---------------------------------------------------------------------------
# 1. action_recorded (3)
# ---------------------------------------------------------------------------


def test_log_action_appends_action_recorded_event(conn, saved_action):
    action_id, _ = saved_action
    rows = _audit_rows(conn, event_type="action_recorded", action_id=action_id)
    assert len(rows) == 1


def test_action_audit_actor_is_agent_id(conn, saved_action):
    action_id, action = saved_action
    row = _audit_rows(conn, event_type="action_recorded", action_id=action_id)[0]
    assert row["actor_type"] == "agent"
    assert row["actor_id"] == action.agent_id


def test_action_audit_metadata_includes_full_action_dict(conn, saved_action):
    action_id, action = saved_action
    row = _audit_rows(conn, event_type="action_recorded", action_id=action_id)[0]
    meta = json.loads(row["metadata_json"])
    assert meta["audit_schema_version"] == "1.0"
    assert meta["action"]["agent_id"] == action.agent_id


# ---------------------------------------------------------------------------
# 2. decision_recorded (5)
# ---------------------------------------------------------------------------


def test_log_decision_appends_decision_recorded_event(conn, saved_decision):
    decision_id, action_id = saved_decision
    rows = _audit_rows(conn, event_type="decision_recorded", decision_id=decision_id)
    assert len(rows) == 1


def test_decision_audit_stores_triggered_rules(conn, saved_decision):
    decision_id, _ = saved_decision
    row = _audit_rows(conn, event_type="decision_recorded", decision_id=decision_id)[0]
    rules = json.loads(row["triggered_rules_json"])
    assert "rule-1" in rules


def test_decision_audit_stores_risk_scores(conn, saved_decision):
    decision_id, _ = saved_decision
    row = _audit_rows(conn, event_type="decision_recorded", decision_id=decision_id)[0]
    scores = json.loads(row["risk_scores_json"])
    assert isinstance(scores, dict)
    assert "security_risk" in scores


def test_decision_audit_stores_blast_radius(conn, saved_decision):
    decision_id, _ = saved_decision
    row = _audit_rows(conn, event_type="decision_recorded", decision_id=decision_id)[0]
    br = json.loads(row["blast_radius_json"])
    assert isinstance(br, dict)
    assert "affected_systems" in br


def test_decision_audit_metadata_includes_policy_decision(conn, saved_decision):
    decision_id, _ = saved_decision
    row = _audit_rows(conn, event_type="decision_recorded", decision_id=decision_id)[0]
    meta = json.loads(row["metadata_json"])
    assert meta["audit_schema_version"] == "1.0"
    assert "policy_decision" in meta


# ---------------------------------------------------------------------------
# 3. escalation_created (4)
# ---------------------------------------------------------------------------


def test_log_escalation_appends_escalation_created_event(conn, saved_escalation):
    escalation_id, decision_id, action_id = saved_escalation
    rows = _audit_rows(conn, event_type="escalation_created", escalation_id=escalation_id)
    assert len(rows) == 1
    assert rows[0]["actor_id"] == "voscus"


def test_escalation_audit_metadata_includes_role_urgency_status(conn, saved_escalation):
    escalation_id, _, _ = saved_escalation
    row = _audit_rows(conn, event_type="escalation_created", escalation_id=escalation_id)[0]
    meta = json.loads(row["metadata_json"])
    assert meta["audit_schema_version"] == "1.0"
    assert meta["role"] == "admin"
    assert meta["urgency"] == "high"
    assert meta["status"] == "pending"


def test_escalation_audit_links_action_decision_escalation_ids(conn, saved_escalation):
    escalation_id, decision_id, action_id = saved_escalation
    row = _audit_rows(conn, event_type="escalation_created", escalation_id=escalation_id)[0]
    assert row["action_id"] == action_id
    assert row["decision_id"] == decision_id
    assert row["escalation_id"] == escalation_id


def test_escalation_audit_actor_is_voscus(conn, saved_escalation):
    escalation_id, _, _ = saved_escalation
    row = _audit_rows(conn, event_type="escalation_created", escalation_id=escalation_id)[0]
    assert row["actor_type"] == "system"
    assert row["actor_id"] == "voscus"


# ---------------------------------------------------------------------------
# 4. human_review_recorded (5)
# ---------------------------------------------------------------------------


def test_approve_action_appends_human_review_recorded_event(conn, svc, saved_escalation):
    _, decision_id, _ = saved_escalation
    svc.approve_action(decision_id, human_id="alice")
    rows = _audit_rows(conn, event_type="human_review_recorded")
    assert len(rows) == 1


def test_reject_action_appends_human_review_recorded_event(conn, svc, saved_escalation):
    _, decision_id, _ = saved_escalation
    svc.reject_action(decision_id, human_id="bob")
    rows = _audit_rows(conn, event_type="human_review_recorded")
    assert len(rows) == 1


def test_human_review_audit_actor_is_human_id(conn, svc, saved_escalation):
    _, decision_id, _ = saved_escalation
    svc.approve_action(decision_id, human_id="alice")
    row = _audit_rows(conn, event_type="human_review_recorded")[0]
    assert row["actor_type"] == "human"
    assert row["actor_id"] == "alice"


def test_human_review_audit_human_review_json_contains_decision_feedback(
    conn, svc, saved_escalation
):
    _, decision_id, _ = saved_escalation
    svc.approve_action(decision_id, human_id="alice", feedback="looks good")
    row = _audit_rows(conn, event_type="human_review_recorded")[0]
    hr = json.loads(row["human_review_json"])
    assert hr["audit_schema_version"] == "1.0"
    assert hr["decision"] == "approved"
    assert hr["feedback"] == "looks good"
    assert hr["human_id"] == "alice"
    assert "reviewed_at" in hr


def test_human_review_audit_links_decision_and_escalation_ids(conn, svc, saved_escalation):
    escalation_id, decision_id, _ = saved_escalation
    svc.approve_action(decision_id, human_id="alice")
    row = _audit_rows(conn, event_type="human_review_recorded")[0]
    assert row["decision_id"] == decision_id
    assert row["escalation_id"] == escalation_id


# ---------------------------------------------------------------------------
# 5. log_review (5)
# ---------------------------------------------------------------------------


def test_log_review_approves_action(conn, svc, saved_escalation):
    escalation_id, decision_id, _ = saved_escalation
    result = svc.log_review(decision_id, human_id="alice", decision="approved")
    assert result is True
    row = conn.execute(
        "SELECT status FROM escalations WHERE escalation_id = ?", (escalation_id,)
    ).fetchone()
    assert row["status"] == "approved"


def test_log_review_rejects_action(conn, svc, saved_escalation):
    escalation_id, decision_id, _ = saved_escalation
    result = svc.log_review(decision_id, human_id="bob", decision="rejected")
    assert result is True
    row = conn.execute(
        "SELECT status FROM escalations WHERE escalation_id = ?", (escalation_id,)
    ).fetchone()
    assert row["status"] == "rejected"


def test_log_review_rejects_invalid_decision_value(svc, saved_escalation):
    _, decision_id, _ = saved_escalation
    with pytest.raises(DatabaseError):
        svc.log_review(decision_id, human_id="alice", decision="maybe")


def test_log_review_returns_false_when_no_pending(svc):
    result = svc.log_review("nonexistent-id", human_id="alice", decision="approved")
    assert result is False


def test_log_review_invalid_human_id_raises(svc, saved_escalation):
    _, decision_id, _ = saved_escalation
    with pytest.raises(DatabaseError):
        svc.log_review(decision_id, human_id="", decision="approved")


# ---------------------------------------------------------------------------
# 6. get_audit_trail filters (4)
# ---------------------------------------------------------------------------


def test_get_audit_trail_filters_by_decision_id(svc, saved_escalation):
    _, decision_id, _ = saved_escalation
    trail = svc.get_audit_trail(filters={"decision_id": decision_id})
    assert all(r["decision_id"] == decision_id for r in trail)
    assert len(trail) >= 1


def test_get_audit_trail_filters_by_escalation_id(svc, saved_escalation):
    escalation_id, _, _ = saved_escalation
    trail = svc.get_audit_trail(filters={"escalation_id": escalation_id})
    assert all(r["escalation_id"] == escalation_id for r in trail)
    assert len(trail) >= 1


def test_get_audit_trail_filters_by_actor_id(svc, saved_escalation):
    _, decision_id, _ = saved_escalation
    svc.approve_action(decision_id, human_id="reviewer99")
    trail = svc.get_audit_trail(filters={"actor_id": "reviewer99"})
    assert all(r["actor_id"] == "reviewer99" for r in trail)
    assert len(trail) >= 1


def test_get_audit_trail_rejects_unknown_filter(svc):
    with pytest.raises(DatabaseError):
        svc.get_audit_trail(filters={"bad_column": "x"})


# ---------------------------------------------------------------------------
# 7. Idempotency (1)
# ---------------------------------------------------------------------------


def test_log_review_double_approve_emits_only_one_human_review_recorded(
    conn, svc, saved_escalation
):
    _, decision_id, _ = saved_escalation
    svc.log_review(decision_id, human_id="alice", decision="approved")
    second = svc.log_review(decision_id, human_id="alice", decision="approved")
    assert second is False
    rows = _audit_rows(conn, event_type="human_review_recorded")
    assert len(rows) == 1


# ---------------------------------------------------------------------------
# 8. action_id linkage (1)
# ---------------------------------------------------------------------------


def test_human_review_recorded_action_id_matches_original_action(conn, svc, saved_escalation):
    _, decision_id, action_id = saved_escalation
    svc.approve_action(decision_id, human_id="alice")
    row = _audit_rows(conn, event_type="human_review_recorded")[0]
    assert row["action_id"] == action_id


# ---------------------------------------------------------------------------
# 9. Dual-event distinctness (1)
# ---------------------------------------------------------------------------


def test_approval_emits_two_distinct_audit_rows(conn, svc, saved_escalation):
    _, decision_id, _ = saved_escalation
    svc.approve_action(decision_id, human_id="alice")
    resolved_row = _audit_rows(conn, event_type="escalation_resolved")
    review_row = _audit_rows(conn, event_type="human_review_recorded")
    assert len(resolved_row) == 1
    assert len(review_row) == 1
    assert resolved_row[0]["audit_id"] != review_row[0]["audit_id"]


# ---------------------------------------------------------------------------
# 10. Atomicity (1)
# ---------------------------------------------------------------------------


def test_log_decision_audit_failure_rolls_back_decision_insert(conn, svc, saved_action):
    action_id, _ = saved_action
    with patch("voscus.db.service.append_audit_event", side_effect=DatabaseError("injected")):
        with pytest.raises(DatabaseError):
            svc.log_decision(action_id, _make_decision_result())
    count = conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
    assert count == 0


# ---------------------------------------------------------------------------
# 11. Immutability (3)
# ---------------------------------------------------------------------------


def test_no_audit_update_delete_methods(svc):
    assert not hasattr(svc, "update_audit_event")
    assert not hasattr(svc, "delete_audit_event")


def test_audit_log_update_raises(conn, svc, saved_action):
    action_id, _ = saved_action
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE audit_log SET actor_id = 'hacked' WHERE action_id = ?", (action_id,))


def test_audit_log_delete_raises(conn, svc, saved_action):
    action_id, _ = saved_action
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("DELETE FROM audit_log WHERE action_id = ?", (action_id,))


# ---------------------------------------------------------------------------
# 12. Full audit flow (1)
# ---------------------------------------------------------------------------


def test_full_audit_flow_produces_exactly_five_events(conn, svc):
    action = make_action()
    action_id = svc.log_action(action)
    decision_id = svc.log_decision(action_id, _make_decision_result())
    svc.log_escalation(decision_id, role="admin", urgency="critical")
    svc.approve_action(decision_id, human_id="reviewer-x", feedback="approved")

    trail = svc.get_audit_trail(filters={"action_id": action_id})
    assert len(trail) == 5

    event_types = {r["event_type"] for r in trail}
    assert event_types == {
        "action_recorded",
        "decision_recorded",
        "escalation_created",
        "escalation_resolved",
        "human_review_recorded",
    }

    # Verify deterministic ordering: each row's (created_at, audit_id) pair is non-decreasing
    keys = [(r["created_at"], r["audit_id"]) for r in trail]
    assert keys == sorted(keys)


# ---------------------------------------------------------------------------
# 13. Hash chain integration
# ---------------------------------------------------------------------------


def test_audit_chain_is_valid_after_full_flow(conn, svc):
    from voscus.db.audit_hash import verify_audit_chain

    action = make_action()
    action_id = svc.log_action(action)
    svc.log_decision(action_id, _make_decision_result())

    result = verify_audit_chain(conn)
    assert result.valid is True
    assert result.checked_count == 2


def test_decision_audit_metadata_contains_policy_version_and_reasons(conn, svc, saved_action):
    action_id, _ = saved_action
    decision = _make_decision_result()
    svc.log_decision(action_id, decision)

    row = conn.execute(
        "SELECT metadata_json FROM audit_log WHERE event_type = 'decision_recorded'"
    ).fetchone()
    assert row is not None
    meta = json.loads(row["metadata_json"])
    assert "policy_version" in meta
    assert "reasons" in meta
    assert isinstance(meta["reasons"], list)
