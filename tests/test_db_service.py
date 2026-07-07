"""Tests for DatabaseService (src/voscus/db/service.py)."""

from __future__ import annotations

import json
import sqlite3
from uuid import uuid4

import pytest

from tests.factories import make_action, make_blast_radius, make_risk_score
from voscus.db.service import DatabaseService
from voscus.db.store import (
    DatabaseError,
    connect_db,
    initialize_db,
    record_action,
    record_decision,
)
from voscus.engine.decision_engine import DecisionResult
from voscus.engine.explanation_engine import Explanation, TriggeredRule
from voscus.engine.orchestrator import EvaluationResult
from voscus.engine.provenance import CONNECTOR_OBSERVED, UNVERIFIED_INPUT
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
def svc(conn) -> DatabaseService:
    return DatabaseService(conn)


@pytest.fixture()
def saved_action(conn, svc):
    """Return (action_id, action) with action already persisted."""
    action = make_action()
    action_id = svc.log_action(action)
    return action_id, action


@pytest.fixture()
def saved_decision(conn, svc, saved_action):
    """Return (decision_id, action_id) with decision already persisted."""
    action_id, _ = saved_action
    decision_id = svc.log_decision(action_id, _make_decision_result())
    return decision_id, action_id


@pytest.fixture()
def saved_escalation(conn, svc, saved_decision):
    """Return (escalation_id, decision_id, action_id) with escalation already persisted."""
    decision_id, action_id = saved_decision
    escalation_id = svc.log_escalation(decision_id, role="admin", urgency="high")
    return escalation_id, decision_id, action_id


# ---------------------------------------------------------------------------
# 1. Initialization
# ---------------------------------------------------------------------------


def test_database_service_initializes(conn):
    svc = DatabaseService(conn)
    assert svc is not None


# ---------------------------------------------------------------------------
# 2. log_action
# ---------------------------------------------------------------------------


def test_log_action_returns_action_id(svc):
    action = make_action()
    action_id = svc.log_action(action)
    assert isinstance(action_id, str)
    assert action_id == str(action.id)


def test_log_action_duplicate_raises_integrity_error(svc):
    action = make_action()
    svc.log_action(action)
    with pytest.raises(sqlite3.IntegrityError):
        svc.log_action(action)


def test_log_action_non_action_raises_database_error(svc):
    with pytest.raises(DatabaseError):
        svc.log_action({"not": "an action"})  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 3. log_decision
# ---------------------------------------------------------------------------


def test_log_decision_returns_decision_id(svc, saved_action):
    action_id, _ = saved_action
    decision_id = svc.log_decision(action_id, _make_decision_result())
    assert isinstance(decision_id, str)
    # Must be a valid UUID format
    from uuid import UUID  # noqa: PLC0415
    UUID(decision_id)


def test_log_decision_missing_action_raises_integrity_error(svc):
    with pytest.raises(sqlite3.IntegrityError):
        svc.log_decision("nonexistent-action-id", _make_decision_result())


def test_log_decision_with_explanation_stores_explanation_json(conn, svc, saved_action):
    action_id, _ = saved_action
    decision_id = svc.log_decision(action_id, _make_decision_result(), _make_explanation())
    row = conn.execute(
        "SELECT explanation_json FROM decisions WHERE decision_id = ?",
        (decision_id,),
    ).fetchone()
    assert row["explanation_json"] is not None


# ---------------------------------------------------------------------------
# 4. log_escalation
# ---------------------------------------------------------------------------


def test_log_escalation_returns_escalation_id(svc, saved_decision):
    decision_id, _ = saved_decision
    escalation_id = svc.log_escalation(decision_id, role="admin", urgency="high")
    assert isinstance(escalation_id, str)
    from uuid import UUID  # noqa: PLC0415
    UUID(escalation_id)


def test_log_escalation_invalid_urgency_raises_database_error(svc, saved_decision):
    decision_id, _ = saved_decision
    with pytest.raises(DatabaseError):
        svc.log_escalation(decision_id, role="admin", urgency="extreme")


def test_log_escalation_emits_audit_event(conn, svc, saved_decision):
    decision_id, _ = saved_decision
    svc.log_escalation(decision_id, role="admin", urgency="high")
    rows = conn.execute(
        "SELECT event_type FROM audit_log WHERE event_type = 'escalation_created'"
    ).fetchall()
    assert len(rows) >= 1


# ---------------------------------------------------------------------------
# 5. get_pending_approvals
# ---------------------------------------------------------------------------


def test_get_pending_approvals_returns_pending(svc, saved_escalation):
    escalation_id, decision_id, _ = saved_escalation
    pending = svc.get_pending_approvals()
    ids = [r["escalation_id"] for r in pending]
    assert escalation_id in ids


def test_get_pending_approvals_excludes_approved(conn, svc, saved_escalation):
    escalation_id, decision_id, _ = saved_escalation
    svc.approve_action(decision_id, human_id="reviewer1")
    pending = svc.get_pending_approvals()
    ids = [r["escalation_id"] for r in pending]
    assert escalation_id not in ids


def test_get_pending_approvals_excludes_rejected(conn, svc, saved_escalation):
    escalation_id, decision_id, _ = saved_escalation
    svc.reject_action(decision_id, human_id="reviewer1")
    pending = svc.get_pending_approvals()
    ids = [r["escalation_id"] for r in pending]
    assert escalation_id not in ids


def test_get_pending_approvals_ordered_by_created_at(conn, svc, saved_decision):
    decision_id, action_id = saved_decision
    # Create a second action+decision so each escalation has its own FK
    action2 = make_action(id=uuid4())
    with conn:
        action_id2 = record_action(conn, action2)
        decision_id2 = record_decision(conn, action_id2, _make_decision_result())
    esc_id1 = svc.log_escalation(decision_id, role="admin", urgency="low")
    esc_id2 = svc.log_escalation(decision_id2, role="ops", urgency="medium")
    pending = svc.get_pending_approvals()
    our_rows = [r for r in pending if r["escalation_id"] in {esc_id1, esc_id2}]
    assert len(our_rows) == 2
    # Verify the returned rows are in (created_at ASC, escalation_id ASC) order —
    # the secondary UUID sort handles same-timestamp ties deterministically.
    expected = sorted(our_rows, key=lambda r: (r["created_at"], r["escalation_id"]))
    assert our_rows == expected


# ---------------------------------------------------------------------------
# 6. approve_action
# ---------------------------------------------------------------------------


def test_approve_action_returns_true_when_pending_exists(svc, saved_escalation):
    _, decision_id, _ = saved_escalation
    result = svc.approve_action(decision_id, human_id="alice")
    assert result is True


def test_approve_action_sets_escalation_approved(conn, svc, saved_escalation):
    escalation_id, decision_id, _ = saved_escalation
    svc.approve_action(decision_id, human_id="alice")
    row = conn.execute(
        "SELECT status FROM escalations WHERE escalation_id = ?",
        (escalation_id,),
    ).fetchone()
    assert row["status"] == "approved"


def test_approve_action_returns_false_when_no_pending(svc):
    result = svc.approve_action("nonexistent-decision-id", human_id="alice")
    assert result is False


def test_approve_action_returns_false_after_double_approve(svc, saved_escalation):
    _, decision_id, _ = saved_escalation
    svc.approve_action(decision_id, human_id="alice")
    result = svc.approve_action(decision_id, human_id="alice")
    assert result is False


def test_approve_action_invalid_human_id_raises_database_error(svc, saved_escalation):
    _, decision_id, _ = saved_escalation
    with pytest.raises(DatabaseError):
        svc.approve_action(decision_id, human_id="")


# ---------------------------------------------------------------------------
# 7. reject_action
# ---------------------------------------------------------------------------


def test_reject_action_returns_true_when_pending_exists(svc, saved_escalation):
    _, decision_id, _ = saved_escalation
    result = svc.reject_action(decision_id, human_id="bob")
    assert result is True


def test_reject_action_sets_escalation_rejected(conn, svc, saved_escalation):
    escalation_id, decision_id, _ = saved_escalation
    svc.reject_action(decision_id, human_id="bob")
    row = conn.execute(
        "SELECT status FROM escalations WHERE escalation_id = ?",
        (escalation_id,),
    ).fetchone()
    assert row["status"] == "rejected"


def test_reject_action_returns_false_when_no_pending(svc):
    result = svc.reject_action("nonexistent-decision-id", human_id="bob")
    assert result is False


def test_reject_action_invalid_human_id_raises_database_error(svc, saved_escalation):
    _, decision_id, _ = saved_escalation
    with pytest.raises(DatabaseError):
        svc.reject_action(decision_id, human_id="   ")


def test_reject_action_returns_false_after_double_reject(svc, saved_escalation):
    _, decision_id, _ = saved_escalation
    svc.reject_action(decision_id, human_id="bob")
    result = svc.reject_action(decision_id, human_id="bob")
    assert result is False


# ---------------------------------------------------------------------------
# 8. feedback in audit
# ---------------------------------------------------------------------------


def test_feedback_stored_in_human_review_audit_event(conn, svc, saved_escalation):
    _, decision_id, _ = saved_escalation
    svc.approve_action(decision_id, human_id="alice", feedback="LGTM")
    row = conn.execute(
        "SELECT human_review_json FROM audit_log WHERE event_type = 'escalation_resolved'"
    ).fetchone()
    assert row is not None
    parsed = json.loads(row["human_review_json"])
    assert parsed["feedback"] == "LGTM"


def test_approve_action_audit_actor_id_equals_human_id(conn, svc, saved_escalation):
    _, decision_id, _ = saved_escalation
    svc.approve_action(decision_id, human_id="alice123")
    row = conn.execute(
        "SELECT actor_id FROM audit_log WHERE event_type = 'escalation_resolved'"
    ).fetchone()
    assert row is not None
    assert row["actor_id"] == "alice123"


# ---------------------------------------------------------------------------
# 9. get_audit_trail
# ---------------------------------------------------------------------------


def test_get_audit_trail_returns_all_rows(svc, saved_escalation):
    trail = svc.get_audit_trail()
    assert len(trail) >= 1


def test_get_audit_trail_filters_by_action_id(svc, saved_escalation):
    _, _, action_id = saved_escalation
    trail = svc.get_audit_trail(filters={"action_id": action_id})
    assert all(r["action_id"] == action_id for r in trail)
    assert len(trail) >= 1


def test_get_audit_trail_filters_by_event_type(svc, saved_escalation):
    trail = svc.get_audit_trail(filters={"event_type": "escalation_created"})
    assert all(r["event_type"] == "escalation_created" for r in trail)
    assert len(trail) >= 1


def test_get_audit_trail_multiple_filters_combine(svc, saved_escalation):
    _, _, action_id = saved_escalation
    trail = svc.get_audit_trail(
        filters={"action_id": action_id, "event_type": "escalation_created"}
    )
    assert all(
        r["action_id"] == action_id and r["event_type"] == "escalation_created"
        for r in trail
    )
    assert len(trail) >= 1


def test_get_audit_trail_rejects_unknown_filter(svc):
    with pytest.raises(DatabaseError):
        svc.get_audit_trail(filters={"nonexistent_col": "value"})


def test_get_audit_trail_rejects_invalid_limit(svc, saved_escalation):
    with pytest.raises(DatabaseError):
        svc.get_audit_trail(filters={"limit": -1})


def test_get_audit_trail_rejects_bool_limit(svc, saved_escalation):
    with pytest.raises(DatabaseError):
        svc.get_audit_trail(filters={"limit": True})


def test_get_audit_trail_limit_applied(conn, svc, saved_action):
    action_id, _ = saved_action
    decision_id = svc.log_decision(action_id, _make_decision_result())
    svc.log_escalation(decision_id, role="admin", urgency="low")
    # At this point audit_log has at least escalation_created (1 row).
    # We want 3 rows total; append two more manually.
    from voscus.db.store import append_audit_event  # noqa: PLC0415
    with conn:
        append_audit_event(
            conn, action_id=action_id, event_type="policy_reloaded",
            actor_type="system", actor_id="voscus-core",
        )
        append_audit_event(
            conn, action_id=action_id, event_type="policy_reloaded",
            actor_type="system", actor_id="voscus-core",
        )
    total = svc.get_audit_trail()
    assert len(total) >= 3
    limited = svc.get_audit_trail(filters={"limit": 2})
    assert len(limited) == 2


def test_get_audit_trail_ordered_by_created_at(conn, svc, saved_action):
    action_id, _ = saved_action
    decision_id = svc.log_decision(action_id, _make_decision_result())
    svc.log_escalation(decision_id, role="admin", urgency="low")
    trail = svc.get_audit_trail()
    timestamps = [r["created_at"] for r in trail]
    assert timestamps == sorted(timestamps)


# ---------------------------------------------------------------------------
# 10. Full flow
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# 11. persist_evaluation atomicity
# ---------------------------------------------------------------------------


def test_persist_evaluation_is_atomic(svc, conn):
    """persist_evaluation() atomicity: last-step failure rolls back all prior writes."""
    from unittest.mock import patch

    from voscus.engine.blast_radius import SoftwareBlastRadius
    from voscus.engine.explanation_engine import build_explanation

    action = make_action()
    sbr = SoftwareBlastRadius(
        scope="team",
        affected_systems=["github"],
        affected_users=0,
        is_reversible=True,
        recovery_difficulty="easy",
        recovery_time_minutes=30,
        human_summary="Test action affects github.",
    )
    dr = DecisionResult(
        decision=FinalDecision.ESCALATE,
        triggered_rules=("test-rule",),
        risk_scores=make_risk_score(),
        blast_radius=make_blast_radius(),
        explanation="Requires approval",
        policy_decision=PolicyDecision.ESCALATE,
        risk_threshold_triggered=None,
        policy_version="2026.06.09",
    )
    explanation = build_explanation(action, dr, sbr)

    evaluation = EvaluationResult(
        decision_result=dr, blast_radius=sbr, explanation=explanation
    )
    with patch(
        "voscus.db.service.create_escalation",
        side_effect=sqlite3.OperationalError("escalation fail"),
    ):
        with pytest.raises(sqlite3.OperationalError):
            svc.persist_evaluation(action, evaluation)

    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == 0


# ---------------------------------------------------------------------------
# 12. Full flow
# ---------------------------------------------------------------------------


def test_full_service_flow(conn, svc):
    action = make_action()
    action_id = svc.log_action(action)

    decision_id = svc.log_decision(action_id, _make_decision_result())

    escalation_id = svc.log_escalation(decision_id, role="admin", urgency="critical")

    pending = svc.get_pending_approvals()
    assert any(r["escalation_id"] == escalation_id for r in pending)

    approved = svc.approve_action(decision_id, human_id="reviewer-x", feedback="all good")
    assert approved is True

    # Escalation must now be resolved
    esc_row = conn.execute(
        "SELECT status FROM escalations WHERE escalation_id = ?",
        (escalation_id,),
    ).fetchone()
    assert esc_row["status"] == "approved"

    trail = svc.get_audit_trail(filters={"action_id": action_id})
    event_types = {r["event_type"] for r in trail}
    assert "escalation_created" in event_types
    assert "escalation_resolved" in event_types


# ---------------------------------------------------------------------------
# 13. _SCOPE_TO_URGENCY warning logging
# ---------------------------------------------------------------------------


def _make_require_approval_result() -> DecisionResult:
    return DecisionResult(
        decision=FinalDecision.ESCALATE,
        triggered_rules=("test-rule",),
        risk_scores=make_risk_score(),
        blast_radius=make_blast_radius(),
        explanation="Requires approval",
        policy_decision=PolicyDecision.ESCALATE,
        risk_threshold_triggered=None,
        policy_version="2026.06.09",
    )


def test_persist_evaluation_known_scope_does_not_warn(svc, caplog):
    """Known scopes are looked up silently — no warning emitted."""
    import logging

    from voscus.engine.blast_radius import SoftwareBlastRadius
    from voscus.engine.explanation_engine import build_explanation

    action = make_action()
    sbr = SoftwareBlastRadius(
        scope="team",
        affected_systems=["github"],
        affected_users=0,
        is_reversible=True,
        recovery_difficulty="easy",
        recovery_time_minutes=30,
        human_summary="Test.",
    )
    dr = _make_require_approval_result()
    explanation = build_explanation(action, dr, sbr)

    evaluation = EvaluationResult(
        decision_result=dr, blast_radius=sbr, explanation=explanation
    )
    with caplog.at_level(logging.WARNING, logger="voscus.db.service"):
        svc.persist_evaluation(action, evaluation)

    assert "Unknown" not in caplog.text


def test_persist_evaluation_unknown_scope_warns_and_falls_back_to_high(svc, conn, caplog):
    """Unknown scope emits exactly one warning and persists urgency 'high'."""
    import logging
    from unittest.mock import MagicMock

    from voscus.engine.blast_radius import SoftwareBlastRadius
    from voscus.engine.explanation_engine import build_explanation

    action = make_action()
    real_sbr = SoftwareBlastRadius(
        scope="team",
        affected_systems=["github"],
        affected_users=0,
        is_reversible=True,
        recovery_difficulty="easy",
        recovery_time_minutes=30,
        human_summary="Test.",
    )
    dr = _make_require_approval_result()
    explanation = build_explanation(action, dr, real_sbr)

    mock_sbr = MagicMock(spec=SoftwareBlastRadius)
    mock_sbr.scope = "unknown_scope"

    evaluation = EvaluationResult(
        decision_result=dr, blast_radius=mock_sbr, explanation=explanation
    )
    with caplog.at_level(logging.WARNING, logger="voscus.db.service"):
        svc.persist_evaluation(action, evaluation)

    assert "Unknown blast_radius.scope" in caplog.text
    assert "unknown_scope" in caplog.text
    assert len(caplog.records) == 1

    row = conn.execute("SELECT urgency FROM escalations").fetchone()
    assert row["urgency"] == "high"


# ---------------------------------------------------------------------------
# Section 14 — Canonical blast-radius persistence
# ---------------------------------------------------------------------------


def test_scope_to_urgency_uses_canonical_scope_values():
    from voscus.db.service import _SCOPE_TO_URGENCY

    assert _SCOPE_TO_URGENCY["local"] == "low"
    assert _SCOPE_TO_URGENCY["team"] == "medium"
    assert _SCOPE_TO_URGENCY["organization"] == "high"
    assert _SCOPE_TO_URGENCY["critical"] == "critical"
    assert set(_SCOPE_TO_URGENCY.keys()) == {"local", "team", "organization", "critical"}


def test_connector_observed_facts_source_persists_and_round_trips(conn, svc):
    """persist_evaluation records evaluation.facts_source in the decision_recorded
    audit metadata — round-trips for the connector_observed value."""
    action = make_action()
    dr = _make_decision_result()
    evaluation = EvaluationResult(
        decision_result=dr,
        blast_radius=make_blast_radius(),
        explanation=_make_explanation(),
        facts_source=CONNECTOR_OBSERVED,
    )

    svc.persist_evaluation(action, evaluation)

    row = conn.execute(
        "SELECT metadata_json FROM audit_log WHERE event_type = 'decision_recorded'"
    ).fetchone()
    meta = json.loads(row["metadata_json"])
    assert meta["facts_source"] == CONNECTOR_OBSERVED


def test_persisted_facts_source_matches_evaluation_result(conn, svc):
    """Structural-agreement regression: the audit value equals
    evaluation.facts_source — the old two-parameter mismatch (result says one
    thing, audit another) is no longer expressible through the API."""
    action = make_action()
    evaluation = EvaluationResult(
        decision_result=_make_decision_result(),
        blast_radius=make_blast_radius(),
        explanation=_make_explanation(),
        facts_source=UNVERIFIED_INPUT,
    )

    svc.persist_evaluation(action, evaluation)

    row = conn.execute(
        "SELECT metadata_json FROM audit_log WHERE event_type = 'decision_recorded'"
    ).fetchone()
    meta = json.loads(row["metadata_json"])
    assert meta["facts_source"] == evaluation.facts_source


def test_historical_null_facts_source_remains_readable(conn, svc):
    """Audit rows written before the facts_source field existed carry no such
    key in their metadata — they must remain readable (read compatibility;
    only new writes are strict)."""
    from voscus.db.store import append_audit_event

    action_id = svc.log_action(make_action())
    with conn:
        append_audit_event(
            conn,
            action_id=action_id,
            event_type="decision_recorded",
            actor_type="system",
            actor_id="voscus",
            metadata={"audit_schema_version": "1.0"},  # no facts_source key
        )

    trail = svc.get_audit_trail(filters={"action_id": action_id})
    decision_rows = [r for r in trail if r["event_type"] == "decision_recorded"]
    assert len(decision_rows) == 1
    meta = json.loads(decision_rows[0]["metadata_json"])
    assert "facts_source" not in meta  # historical shape, still readable


def test_record_decision_persists_canonical_blast_radius_shape(conn, svc):
    """record_decision writes the canonical 9-field SoftwareBlastRadius shape.

    Historical rows written before this change carry the legacy 5-field shape.
    store.py does not deserialize blast_radius_json into a Python model — those
    rows are read-only audit artifacts. This test confirms the current write
    path stores the canonical shape.
    """
    action = make_action()
    action_id = svc.log_action(action)
    dr = _make_decision_result()

    svc.log_decision(action_id, dr)

    row = conn.execute("SELECT blast_radius_json FROM decisions").fetchone()
    stored = json.loads(row["blast_radius_json"])

    assert "is_reversible" in stored           # canonical field present
    assert "affected_users" in stored          # canonical field present
    assert "human_summary" in stored           # canonical field present
    assert "reversible" not in stored          # legacy field name absent
    assert "affected_resources" not in stored  # legacy-only field absent
