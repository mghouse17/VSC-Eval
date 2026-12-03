"""Tests for DatabaseService (src/voscus/db/service.py)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from uuid import uuid4

import pytest

import voscus.db.service as service_module
import voscus.db.store as store_module
from tests.factories import make_action, make_blast_radius, make_risk_score
from voscus.db.errors import (
    ApprovalAlreadyResolvedError,
    ApprovalNotFoundError,
    ApprovalValidationError,
    AuditValidationError,
)
from voscus.db.service import (
    DatabaseService,
    _human_review_from_json,
    _overall_risk_from_json,
)
from voscus.db.store import (
    DatabaseError,
    connect_db,
    initialize_db,
    is_schema_current,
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


@pytest.fixture()
def approval_escalation(conn, svc, saved_action):
    """Return (escalation_id, decision_id, action_id) for a pending escalation
    linked to an ESCALATE decision — the only state list_pending_approvals()/
    resolve_approval() accept. Deliberately NOT built on saved_escalation,
    which is linked to an ALLOW decision (_make_decision_result()'s default)
    and is reused elsewhere as the "damaged database" fixture for the
    ESCALATE-linkage invariant tests.
    """
    action_id, _ = saved_action
    decision_id = svc.log_decision(action_id, _make_require_approval_result())
    escalation_id = svc.log_escalation(decision_id, role="admin", urgency="high")
    return escalation_id, decision_id, action_id


@pytest.fixture()
def escalate_decision(conn, svc, saved_action):
    """Return (decision_id, action_id) for an ESCALATE decision with one
    triggered rule ("test-rule") and a decoded overall_risk — no
    escalation row, just action_recorded + decision_recorded audit events.
    The audit-listing tests' basic building block.
    """
    action_id, _ = saved_action
    decision_id = svc.log_decision(action_id, _make_require_approval_result())
    return decision_id, action_id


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
        # policy_reloaded carries no action_id: a reload is not an agent
        # operation, and audit_linkage.AUDIT_LINKAGE forbids the field for this
        # event type. These rows are filler for the limit assertion.
        append_audit_event(
            conn, event_type="policy_reloaded",
            actor_type="system", actor_id="voscus-core",
        )
        append_audit_event(
            conn, event_type="policy_reloaded",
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
    # decision_recorded requires decision_id (audit_linkage.AUDIT_LINKAGE): the
    # governance chain must stay reconstructable. The historical shape under
    # test is the METADATA lacking facts_source, not a missing linkage id.
    decision_id = svc.log_decision(action_id, _make_decision_result())
    with conn:
        append_audit_event(
            conn,
            action_id=action_id,
            decision_id=decision_id,
            event_type="decision_recorded",
            actor_type="system",
            actor_id="voscus",
            # No facts_source key: this is the pre-provenance historical shape.
            metadata={"audit_schema_version": "1.0", "historical_fixture": True},
        )

    trail = svc.get_audit_trail(filters={"action_id": action_id})
    decision_rows = [r for r in trail if r["event_type"] == "decision_recorded"]
    # Two rows now: log_decision() writes its own event to satisfy the
    # decision_id linkage requirement, plus the historical-shape row appended
    # above, which is selected by its fixture marker.
    assert len(decision_rows) == 2
    historical = [
        r for r in decision_rows
        if json.loads(r["metadata_json"]).get("historical_fixture")
    ]
    assert len(historical) == 1
    assert "facts_source" not in json.loads(historical[0]["metadata_json"])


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


# ---------------------------------------------------------------------------
# Section 15 — list_pending_approvals / resolve_approval (Task 4.3)
# ---------------------------------------------------------------------------

# --- Fault-injection helpers -------------------------------------------------
#
# audit_log has BEFORE UPDATE/DELETE triggers (prevent_audit_log_update/
# delete) that raise on any post-insert mutation, so every test below that
# needs a corrupted persisted audit event injects the corruption at INSERT
# time via monkeypatch, never via a later UPDATE.


def _audit_ids(conn) -> set:
    return {row["audit_id"] for row in conn.execute("SELECT audit_id FROM audit_log").fetchall()}


def _assert_resolution_rolled_back(conn, *, escalation_id: str, audit_ids_before: set) -> None:
    """Proves a failed resolution rolled back BOTH the escalation status
    change AND any audit row of any shape — an unfiltered before/after
    audit_id set comparison, not a count filtered by escalation_id/
    event_type, since a malformed row committed with the wrong linkage
    would slip past a filtered count unnoticed."""
    escalation = conn.execute(
        "SELECT status, resolved_at FROM escalations WHERE escalation_id = ?",
        (escalation_id,),
    ).fetchone()
    assert escalation["status"] == "pending"
    assert escalation["resolved_at"] is None
    assert _audit_ids(conn) == audit_ids_before


def _patch_resolve_escalation(monkeypatch, transform):
    """Monkeypatch voscus.db.service.resolve_escalation so the real status
    UPDATE + audit INSERT still happen, but the returned audit_id is passed
    through `transform` — simulating resolve_escalation misbehaving without
    touching audit_log via UPDATE."""
    real_resolve = service_module.resolve_escalation

    def _fake_resolve(conn_arg, escalation_id_arg, status, human_review=None):
        audit_id = real_resolve(conn_arg, escalation_id_arg, status, human_review=human_review)
        return transform(audit_id)

    monkeypatch.setattr(service_module, "resolve_escalation", _fake_resolve)


def _patch_resolve_escalation_human_review(monkeypatch, mutate):
    """Monkeypatch voscus.db.service.resolve_escalation to mutate the
    human_review dict it forwards to the real function before persisting —
    corrupts the audit event's CONTENT via a genuine INSERT, never a
    post-insert UPDATE."""
    real_resolve = service_module.resolve_escalation

    def _fake_resolve(conn_arg, escalation_id_arg, status, human_review=None):
        mutated = mutate(dict(human_review)) if human_review is not None else human_review
        return real_resolve(conn_arg, escalation_id_arg, status, human_review=mutated)

    monkeypatch.setattr(service_module, "resolve_escalation", _fake_resolve)


def _patch_insert_audit_event(monkeypatch, overrides: dict):
    """Monkeypatch voscus.db.store._insert_audit_event to override specific
    keyword arguments only for the escalation_resolved event, before
    delegating to the real insert — corrupts the persisted event's SHAPE
    (event_type/actor_type/actor_id/decision/human_review_json text) via a
    genuine INSERT, never a post-insert UPDATE."""
    real_insert = store_module._insert_audit_event  # noqa: SLF001

    def _fake_insert(conn_arg, **kwargs):
        if kwargs.get("event_type") == "escalation_resolved":
            kwargs = {**kwargs, **overrides}
        return real_insert(conn_arg, **kwargs)

    monkeypatch.setattr(store_module, "_insert_audit_event", _fake_insert)


def _fully_migrated_conn() -> sqlite3.Connection:
    c = connect_db(":memory:")
    initialize_db(c)
    return c


# --- list_pending_approvals ---------------------------------------------------


def test_list_pending_approvals_returns_richer_shape(svc, approval_escalation):
    escalation_id, decision_id, action_id = approval_escalation
    matches = [r for r in svc.list_pending_approvals() if r["escalation_id"] == escalation_id]
    assert len(matches) == 1
    record = matches[0]
    assert record["decision_id"] == decision_id
    assert record["action_id"] == action_id
    assert record["decision"] == "ESCALATE"
    assert "policy_version" in record
    assert "overall_risk" in record


def test_list_pending_approvals_excludes_resolved(svc, approval_escalation):
    escalation_id, _, _ = approval_escalation
    svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    assert all(r["escalation_id"] != escalation_id for r in svc.list_pending_approvals())


def test_list_pending_approvals_respects_limit(svc):
    for _ in range(2):
        action_id = svc.log_action(make_action(id=uuid4()))
        decision_id = svc.log_decision(action_id, _make_require_approval_result())
        svc.log_escalation(decision_id, role="admin", urgency="high")
    assert len(svc.list_pending_approvals(limit=1)) == 1


def test_list_pending_approvals_rejects_invalid_limit(svc):
    with pytest.raises(ApprovalValidationError):
        svc.list_pending_approvals(limit=0)


def test_list_pending_approvals_rejects_limit_over_maximum(svc):
    with pytest.raises(ApprovalValidationError):
        svc.list_pending_approvals(limit=1001)


def test_list_pending_approvals_fails_for_non_escalate_decision(svc, saved_escalation):
    with pytest.raises(DatabaseError, match="invalid decision"):
        svc.list_pending_approvals()


# --- resolve_approval: happy path & validation --------------------------------


def test_resolve_approval_approves_pending_record(conn, svc, approval_escalation):
    escalation_id, _, _ = approval_escalation
    record = svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="Looks good")
    assert record["status"] == "approved"
    row = conn.execute(
        "SELECT status FROM escalations WHERE escalation_id = ?", (escalation_id,)
    ).fetchone()
    assert row["status"] == "approved"


def test_resolve_approval_rejects_pending_record(conn, svc, approval_escalation):
    escalation_id, _, _ = approval_escalation
    record = svc.resolve_approval(approval_id=escalation_id, outcome="rejected", reason="Not safe")
    assert record["status"] == "rejected"


def test_resolve_approval_raises_not_found_for_unknown_id(svc):
    with pytest.raises(ApprovalNotFoundError):
        svc.resolve_approval(approval_id=str(uuid4()), outcome="approved", reason="ok")


def test_resolve_approval_raises_already_resolved_for_resolved_id(svc, approval_escalation):
    escalation_id, _, _ = approval_escalation
    svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="first")
    with pytest.raises(ApprovalAlreadyResolvedError):
        svc.resolve_approval(approval_id=escalation_id, outcome="rejected", reason="second")


def _corrupt_status(conn, escalation_id: str, status: str) -> None:
    """Inject a status outside the CHECK vocabulary (only reachable by tampering/damage)
    by temporarily bypassing the CHECK constraint."""
    conn.execute("PRAGMA ignore_check_constraints = ON")
    conn.execute(
        "UPDATE escalations SET status = ? WHERE escalation_id = ?", (status, escalation_id)
    )
    conn.execute("PRAGMA ignore_check_constraints = OFF")


def test_resolve_approval_conflicts_for_already_cancelled(conn, svc, approval_escalation):
    # 'cancelled' is a legitimate terminal state (operator cancellation), so resolving
    # an already-cancelled approval is a conflict, not a corrupt-status error.
    escalation_id, _, _ = approval_escalation
    conn.execute(
        "UPDATE escalations SET status = 'cancelled' WHERE escalation_id = ?", (escalation_id,)
    )
    with pytest.raises(ApprovalAlreadyResolvedError) as exc_info:
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    assert exc_info.value.status == "cancelled"


def test_resolve_approval_fails_for_invalid_stored_status(conn, svc, approval_escalation):
    escalation_id, _, _ = approval_escalation
    _corrupt_status(conn, escalation_id, "corrupted")
    with pytest.raises(DatabaseError, match="Stored approval status is invalid"):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")


def test_resolve_approval_does_not_echo_corrupt_status(conn, svc, approval_escalation):
    escalation_id, _, _ = approval_escalation
    _corrupt_status(conn, escalation_id, "corrupted")
    with pytest.raises(DatabaseError) as exc_info:
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    assert "corrupted" not in str(exc_info.value)


def test_resolve_approval_rejects_empty_or_whitespace_reason(svc, approval_escalation):
    escalation_id, _, _ = approval_escalation
    with pytest.raises(ApprovalValidationError):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="   ")


def test_resolve_approval_rejects_reason_over_max_length(svc, approval_escalation):
    escalation_id, _, _ = approval_escalation
    with pytest.raises(ApprovalValidationError):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="x" * 2001)


def test_resolve_approval_rejects_empty_approval_id(svc):
    with pytest.raises(ApprovalValidationError):
        svc.resolve_approval(approval_id="   ", outcome="approved", reason="ok")


def test_resolve_approval_rejects_malformed_approval_id(svc):
    with pytest.raises(ApprovalValidationError):
        svc.resolve_approval(approval_id="not-a-uuid", outcome="approved", reason="ok")


def test_resolve_approval_normalizes_reviewed_by_whitespace(svc, approval_escalation):
    escalation_id, _, _ = approval_escalation
    record = svc.resolve_approval(
        approval_id=escalation_id, outcome="approved", reason="ok", reviewed_by="  alice  "
    )
    assert record["reviewed_by"] == "alice"


def test_resolve_approval_normalizes_reason_whitespace(svc, approval_escalation):
    escalation_id, _, _ = approval_escalation
    record = svc.resolve_approval(
        approval_id=escalation_id, outcome="approved", reason="  Looks good  "
    )
    assert record["reason"] == "Looks good"


def test_resolve_approval_rejects_oversized_reviewer(svc, approval_escalation):
    escalation_id, _, _ = approval_escalation
    with pytest.raises(ApprovalValidationError):
        svc.resolve_approval(
            approval_id=escalation_id, outcome="approved", reason="ok", reviewed_by="x" * 321
        )


def test_resolve_approval_rejects_non_string_outcome(svc, approval_escalation):
    escalation_id, _, _ = approval_escalation
    with pytest.raises(ApprovalValidationError):
        svc.resolve_approval(approval_id=escalation_id, outcome=123, reason="ok")  # type: ignore[arg-type]


def test_resolve_approval_reviewed_by_none_persists_as_null_not_string_none(conn, svc, approval_escalation):
    escalation_id, _, _ = approval_escalation
    record = svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    assert record["reviewed_by"] is None
    row = conn.execute(
        "SELECT human_review_json FROM audit_log"
        " WHERE escalation_id = ? AND event_type = 'escalation_resolved'",
        (escalation_id,),
    ).fetchone()
    assert json.loads(row["human_review_json"])["reviewer"] is None


def test_resolve_approval_returns_overall_risk_in_record(svc, approval_escalation):
    escalation_id, _, _ = approval_escalation
    record = svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    assert isinstance(record["overall_risk"], float)


def test_resolve_approval_returns_persisted_review_data(svc, approval_escalation):
    escalation_id, _, _ = approval_escalation
    record = svc.resolve_approval(
        approval_id=escalation_id, outcome="rejected", reason="Too risky", reviewed_by="bob"
    )
    assert record["reason"] == "Too risky"
    assert record["reviewed_by"] == "bob"
    assert record["review_outcome"] == "rejected"


def test_resolve_approval_review_data_matches_audit_record(conn, svc, approval_escalation):
    escalation_id, _, _ = approval_escalation
    record = svc.resolve_approval(
        approval_id=escalation_id, outcome="approved", reason="Fine", reviewed_by="carol"
    )
    row = conn.execute(
        "SELECT human_review_json FROM audit_log"
        " WHERE escalation_id = ? AND event_type = 'escalation_resolved'",
        (escalation_id,),
    ).fetchone()
    parsed = json.loads(row["human_review_json"])
    assert parsed["feedback"] == record["reason"]
    assert parsed["reviewer"] == record["reviewed_by"]
    assert parsed["decision"] == record["review_outcome"]


def test_resolve_approval_preserves_real_database_failure(svc, monkeypatch, approval_escalation):
    escalation_id, _, _ = approval_escalation

    def _boom(conn_arg, **kwargs):  # noqa: ARG001
        raise sqlite3.IntegrityError("simulated constraint violation")

    monkeypatch.setattr(store_module, "_insert_audit_event", _boom)
    with pytest.raises(sqlite3.IntegrityError):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")


def test_second_connection_cannot_resolve_completed_approval(tmp_path):
    db_path = tmp_path / "concurrency.db"
    conn_a = connect_db(str(db_path))
    initialize_db(conn_a)
    svc_a = DatabaseService(conn_a)
    action_id = svc_a.log_action(make_action())
    decision_id = svc_a.log_decision(action_id, _make_require_approval_result())
    escalation_id = svc_a.log_escalation(decision_id, role="admin", urgency="high")

    conn_b = connect_db(str(db_path))
    svc_b = DatabaseService(conn_b)
    try:
        svc_a.resolve_approval(approval_id=escalation_id, outcome="approved", reason="first")
        with pytest.raises(ApprovalAlreadyResolvedError):
            svc_b.resolve_approval(approval_id=escalation_id, outcome="rejected", reason="second")
    finally:
        conn_a.close()
        conn_b.close()


# --- resolve_escalation (store-layer return value) -----------------------------


def test_resolve_escalation_returns_audit_id_of_resolved_event(conn, approval_escalation):
    escalation_id, _, _ = approval_escalation
    with conn:
        audit_id = store_module.resolve_escalation(
            conn, escalation_id, status="approved",
            human_review={"reviewer": "alice", "decision": "approved", "feedback": "ok"},
        )
    assert isinstance(audit_id, str)
    row = conn.execute(
        "SELECT event_type FROM audit_log WHERE audit_id = ?", (audit_id,)
    ).fetchone()
    assert row is not None
    assert row["event_type"] == "escalation_resolved"


def test_resolve_escalation_raises_when_audit_event_cannot_be_recorded(conn):
    """A dangling escalation (decision_id that matches no decisions row —
    only constructible with FK enforcement off, simulating a damaged
    database) makes the JOIN-based lookup return None even though the
    conditional status UPDATE still succeeds; resolve_escalation must not
    silently skip the audit event in that case."""
    conn.execute("PRAGMA foreign_keys = OFF")
    escalation_id = str(uuid4())
    conn.execute(
        "INSERT INTO escalations (escalation_id, decision_id, role, urgency, status)"
        " VALUES (?, ?, 'admin', 'high', 'pending')",
        (escalation_id, str(uuid4())),
    )
    conn.execute("PRAGMA foreign_keys = ON")
    with conn:
        with pytest.raises(DatabaseError, match="could not be recorded"):
            store_module.resolve_escalation(
                conn, escalation_id, status="approved",
                human_review={"reviewer": "alice", "decision": "approved", "feedback": "ok"},
            )


# --- resolve_approval: fail-closed post-insert verification --------------------


def test_resolve_approval_fails_when_audit_id_is_missing(svc, monkeypatch, approval_escalation):
    escalation_id, _, _ = approval_escalation
    _patch_resolve_escalation(monkeypatch, lambda _audit_id: None)
    with pytest.raises(DatabaseError, match="did not produce an audit record"):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")


def test_resolve_approval_fails_when_audit_row_is_missing(conn, svc, monkeypatch, approval_escalation):
    escalation_id, _, _ = approval_escalation
    audit_ids_before = _audit_ids(conn)
    _patch_resolve_escalation(monkeypatch, lambda _audit_id: str(uuid4()))
    with pytest.raises(DatabaseError, match="audit record could not be loaded"):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    _assert_resolution_rolled_back(conn, escalation_id=escalation_id, audit_ids_before=audit_ids_before)


def test_resolve_approval_fails_when_review_json_is_malformed(conn, svc, monkeypatch, approval_escalation):
    escalation_id, _, _ = approval_escalation
    audit_ids_before = _audit_ids(conn)
    _patch_insert_audit_event(monkeypatch, {"human_review_json": "{not valid json"})
    with pytest.raises(DatabaseError, match="audit data is invalid"):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    _assert_resolution_rolled_back(conn, escalation_id=escalation_id, audit_ids_before=audit_ids_before)


def test_resolve_approval_fails_when_review_json_is_not_an_object(conn, svc, monkeypatch, approval_escalation):
    escalation_id, _, _ = approval_escalation
    audit_ids_before = _audit_ids(conn)
    _patch_insert_audit_event(monkeypatch, {"human_review_json": "[1, 2, 3]"})
    with pytest.raises(DatabaseError, match="audit data is invalid"):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    _assert_resolution_rolled_back(conn, escalation_id=escalation_id, audit_ids_before=audit_ids_before)


def test_resolve_approval_fails_when_persisted_outcome_is_inconsistent(conn, svc, monkeypatch, approval_escalation):
    escalation_id, _, _ = approval_escalation
    audit_ids_before = _audit_ids(conn)
    _patch_resolve_escalation_human_review(monkeypatch, lambda hr: {**hr, "decision": "rejected"})
    with pytest.raises(DatabaseError, match="outcome is inconsistent"):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    _assert_resolution_rolled_back(conn, escalation_id=escalation_id, audit_ids_before=audit_ids_before)


def test_resolve_approval_fails_when_persisted_reason_is_inconsistent(conn, svc, monkeypatch, approval_escalation):
    escalation_id, _, _ = approval_escalation
    audit_ids_before = _audit_ids(conn)
    _patch_resolve_escalation_human_review(monkeypatch, lambda hr: {**hr, "feedback": "different"})
    with pytest.raises(DatabaseError, match="reason is inconsistent"):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    _assert_resolution_rolled_back(conn, escalation_id=escalation_id, audit_ids_before=audit_ids_before)


def test_resolve_approval_fails_when_persisted_reviewer_is_inconsistent(conn, svc, monkeypatch, approval_escalation):
    """Mutating human_review.reviewer at the resolve_escalation level would
    also change actor_id (both are derived from the same source), which
    would trip the actor-consistency check first instead. Corrupt only the
    persisted JSON text via _insert_audit_event so actor_id (computed from
    the real, unmutated reviewer) still matches and this check fires."""
    escalation_id, _, _ = approval_escalation
    audit_ids_before = _audit_ids(conn)
    corrupted_json = json.dumps({
        "reviewer": "someone-else",
        "decision": "approved",
        "feedback": "ok",
        "reviewer_identity_source": "cli_self_asserted",
    })
    _patch_insert_audit_event(monkeypatch, {"human_review_json": corrupted_json})
    with pytest.raises(DatabaseError, match="reviewer is inconsistent"):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    _assert_resolution_rolled_back(conn, escalation_id=escalation_id, audit_ids_before=audit_ids_before)


def test_resolve_approval_fails_when_audit_event_type_is_wrong(conn, svc, monkeypatch, approval_escalation):
    escalation_id, _, _ = approval_escalation
    audit_ids_before = _audit_ids(conn)
    _patch_insert_audit_event(monkeypatch, {"event_type": "human_review_recorded"})
    with pytest.raises(DatabaseError, match="event type is unexpected"):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    _assert_resolution_rolled_back(conn, escalation_id=escalation_id, audit_ids_before=audit_ids_before)


def test_resolve_approval_fails_when_audit_event_linkage_is_wrong(
    conn, svc, monkeypatch, approval_escalation, saved_escalation
):
    escalation_id, _, _ = approval_escalation
    wrong_escalation_id = saved_escalation[0]
    audit_ids_before = _audit_ids(conn)
    _patch_insert_audit_event(monkeypatch, {"escalation_id": wrong_escalation_id})
    with pytest.raises(DatabaseError, match="linkage is inconsistent"):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    _assert_resolution_rolled_back(conn, escalation_id=escalation_id, audit_ids_before=audit_ids_before)


def test_resolve_approval_fails_for_non_escalate_decision(conn, svc, saved_escalation):
    escalation_id, _, _ = saved_escalation
    audit_ids_before = _audit_ids(conn)
    with pytest.raises(DatabaseError, match="invalid decision"):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    _assert_resolution_rolled_back(conn, escalation_id=escalation_id, audit_ids_before=audit_ids_before)


def test_resolve_approval_fails_when_audit_decision_is_inconsistent(conn, svc, monkeypatch, approval_escalation):
    escalation_id, _, _ = approval_escalation
    audit_ids_before = _audit_ids(conn)
    _patch_insert_audit_event(monkeypatch, {"decision": "ALLOW"})
    with pytest.raises(DatabaseError, match="audit decision is inconsistent"):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    _assert_resolution_rolled_back(conn, escalation_id=escalation_id, audit_ids_before=audit_ids_before)


def test_resolve_approval_fails_when_persisted_status_is_inconsistent(conn, svc, monkeypatch, approval_escalation):
    escalation_id, _, _ = approval_escalation
    audit_ids_before = _audit_ids(conn)
    real_resolve_escalation = store_module.resolve_escalation

    def _fake_resolve(conn_arg, escalation_id_arg, status, human_review=None):
        audit_id = real_resolve_escalation(conn_arg, escalation_id_arg, status, human_review=human_review)
        conn_arg.execute(
            "UPDATE escalations SET status = 'rejected' WHERE escalation_id = ?",
            (escalation_id_arg,),
        )
        return audit_id

    monkeypatch.setattr(service_module, "resolve_escalation", _fake_resolve)
    with pytest.raises(DatabaseError, match="status is inconsistent"):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    _assert_resolution_rolled_back(conn, escalation_id=escalation_id, audit_ids_before=audit_ids_before)


def test_resolve_approval_fails_when_resolved_at_is_missing(conn, svc, monkeypatch, approval_escalation):
    escalation_id, _, _ = approval_escalation
    audit_ids_before = _audit_ids(conn)

    def _fake_resolve(conn_arg, escalation_id_arg, status, human_review=None):
        # The corrupt row is produced by a writer that resolved the escalation
        # and never stamped it -- reached in one step straight from 'pending'.
        # The previous shape (resolve properly, then blank resolved_at) is now
        # refused by migration 041's write-once guard, and rightly so: that is
        # rewriting a recorded resolution, not failing to record one. The
        # service's defensive check still matters, because a pre-041 database
        # can hold exactly this row, so it keeps being exercised here.
        conn_arg.execute(
            "UPDATE escalations SET status = ?, resolved_at = NULL "
            "WHERE escalation_id = ? AND status = 'pending'",
            (status, escalation_id_arg),
        )
        return "audit-id-placeholder"

    monkeypatch.setattr(service_module, "resolve_escalation", _fake_resolve)
    with pytest.raises(DatabaseError, match="timestamp is missing"):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    _assert_resolution_rolled_back(conn, escalation_id=escalation_id, audit_ids_before=audit_ids_before)


def test_resolve_approval_fails_when_audit_actor_type_is_wrong(conn, svc, monkeypatch, approval_escalation):
    escalation_id, _, _ = approval_escalation
    audit_ids_before = _audit_ids(conn)
    _patch_insert_audit_event(monkeypatch, {"actor_type": "system"})
    with pytest.raises(DatabaseError, match="actor type is inconsistent"):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    _assert_resolution_rolled_back(conn, escalation_id=escalation_id, audit_ids_before=audit_ids_before)


def test_resolve_approval_fails_when_audit_actor_id_is_wrong(conn, svc, monkeypatch, approval_escalation):
    """Directly proves the reviewer-actor_id store.py fix round-trips
    correctly end-to-end, not just via the nested JSON."""
    escalation_id, _, _ = approval_escalation
    audit_ids_before = _audit_ids(conn)
    _patch_insert_audit_event(monkeypatch, {"actor_id": "someone-else"})
    with pytest.raises(DatabaseError, match="actor is inconsistent"):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    _assert_resolution_rolled_back(conn, escalation_id=escalation_id, audit_ids_before=audit_ids_before)


def test_resolve_approval_fails_when_audit_entry_hash_is_inconsistent(conn, svc, monkeypatch, approval_escalation):
    escalation_id, _, _ = approval_escalation
    audit_ids_before = _audit_ids(conn)
    monkeypatch.setattr(store_module, "compute_entry_hash", lambda *_a, **_kw: "0" * 64)
    with pytest.raises(DatabaseError, match="entry hash is inconsistent"):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    _assert_resolution_rolled_back(conn, escalation_id=escalation_id, audit_ids_before=audit_ids_before)


def test_resolve_approval_rolls_back_status_update_when_audit_insert_fails(conn, svc, monkeypatch, approval_escalation):
    escalation_id, _, _ = approval_escalation
    audit_ids_before = _audit_ids(conn)

    def _boom(conn_arg, **kwargs):  # noqa: ARG001
        raise sqlite3.OperationalError("simulated insert failure")

    monkeypatch.setattr(store_module, "_insert_audit_event", _boom)
    with pytest.raises(sqlite3.OperationalError):
        svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    _assert_resolution_rolled_back(conn, escalation_id=escalation_id, audit_ids_before=audit_ids_before)


def test_resolve_approval_preserves_full_audit_chain(svc, approval_escalation):
    escalation_id, _, _ = approval_escalation
    before = svc.verify_audit_chain()
    svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    after = svc.verify_audit_chain()
    assert after.valid is True
    assert after.checked_count > before.checked_count


# --- _overall_risk_from_json ----------------------------------------------------


def test_overall_risk_from_json_rejects_malformed_json():
    with pytest.raises(DatabaseError):
        _overall_risk_from_json("{not valid json")


def test_overall_risk_from_json_rejects_non_dict():
    with pytest.raises(DatabaseError):
        _overall_risk_from_json("[1, 2, 3]")


def test_overall_risk_from_json_rejects_non_numeric_value():
    with pytest.raises(DatabaseError):
        _overall_risk_from_json(json.dumps({"overall_risk": "high"}))


def test_overall_risk_from_json_returns_none_for_missing_key():
    assert _overall_risk_from_json(json.dumps({})) is None


def test_overall_risk_from_json_rejects_nan():
    with pytest.raises(DatabaseError):
        _overall_risk_from_json('{"overall_risk": NaN}')


def test_overall_risk_from_json_rejects_infinity():
    with pytest.raises(DatabaseError):
        _overall_risk_from_json('{"overall_risk": Infinity}')


def test_overall_risk_from_json_rejects_negative_value():
    with pytest.raises(DatabaseError):
        _overall_risk_from_json(json.dumps({"overall_risk": -0.1}))


def test_overall_risk_from_json_rejects_value_above_one():
    with pytest.raises(DatabaseError):
        _overall_risk_from_json(json.dumps({"overall_risk": 1.1}))


# --- is_schema_current -----------------------------------------------------------


def test_is_schema_current_true_for_freshly_initialized_db():
    c = _fully_migrated_conn()
    assert is_schema_current(c) is True
    c.close()


def test_is_schema_current_false_missing_recorded_migration():
    c = _fully_migrated_conn()
    c.execute("DELETE FROM schema_migrations WHERE version = '005_audit_hash_chain'")
    assert is_schema_current(c) is False
    c.close()


def test_is_schema_current_false_when_migration_manifest_is_empty(tmp_path, monkeypatch):
    c = _fully_migrated_conn()
    monkeypatch.setattr(store_module, "_MIGRATIONS_DIR", tmp_path)
    assert is_schema_current(c) is False
    c.close()


def test_is_schema_current_false_for_unknown_applied_migration():
    c = _fully_migrated_conn()
    c.execute("INSERT INTO schema_migrations (version) VALUES ('999_unknown_future_migration')")
    assert is_schema_current(c) is False
    c.close()


# A column dropped by the test below may have dependent indexes that must be
# removed first — SQLite refuses to drop a column an index still covers.
# A column may be covered by more than one index, so the value is a sequence
# (the same shape as _COLUMN_TRIGGER_DEPENDENCIES below): migration 042 added
# idx_actions_project_scoped_created alongside migration 001's single-column index.
_COLUMN_INDEX_DEPENDENCIES = {
    ("actions", "agent_id"): (
        "idx_actions_agent_id",
        "idx_actions_project_scoped_created",
    ),
}

# Likewise for triggers whose body names the column. Migration 030 freezes a
# consumed approval authorization by comparing EVERY escalations column, so it
# references the whole row by design.
# A column may be referenced by more than one trigger, so the value is a
# sequence: migration 041 added escalations_resolved_at_is_write_once alongside
# the pre-existing authorization guard, and SQLite refuses to drop a column any
# live trigger still names.
_COLUMN_TRIGGER_DEPENDENCIES = {
    ("escalations", "resolved_at"): (
        "escalations_consumed_authorization_is_immutable",
        "escalations_resolved_at_is_write_once",
    ),
}


@pytest.mark.parametrize("table,column", [
    ("actions", "agent_id"),
    ("decisions", "policy_version"),
    ("escalations", "resolved_at"),
    ("audit_log", "human_review_json"),
    ("audit_log", "entry_hash"),
])
def test_is_schema_current_false_when_required_column_is_missing(table, column):
    c = _fully_migrated_conn()
    for dependent_index in _COLUMN_INDEX_DEPENDENCIES.get((table, column), ()):
        c.execute(f"DROP INDEX {dependent_index}")
    for dependent_trigger in _COLUMN_TRIGGER_DEPENDENCIES.get((table, column), ()):
        c.execute(f"DROP TRIGGER {dependent_trigger}")
    c.execute(f"ALTER TABLE {table} DROP COLUMN {column}")
    assert is_schema_current(c) is False
    c.close()


@pytest.mark.parametrize("trigger_name", ["prevent_audit_log_update", "prevent_audit_log_delete"])
def test_is_schema_current_false_when_required_audit_trigger_is_missing(trigger_name):
    c = _fully_migrated_conn()
    c.execute(f"DROP TRIGGER {trigger_name}")
    assert is_schema_current(c) is False
    c.close()


def test_is_schema_current_false_when_update_trigger_definition_is_modified():
    c = _fully_migrated_conn()
    c.execute("DROP TRIGGER prevent_audit_log_update")
    c.execute(
        "CREATE TRIGGER prevent_audit_log_update BEFORE UPDATE ON audit_log BEGIN SELECT 1; END"
    )
    assert is_schema_current(c) is False
    c.close()


def test_is_schema_current_false_when_delete_trigger_definition_is_modified():
    c = _fully_migrated_conn()
    c.execute("DROP TRIGGER prevent_audit_log_delete")
    c.execute(
        "CREATE TRIGGER prevent_audit_log_delete BEFORE DELETE ON audit_log BEGIN SELECT 1; END"
    )
    assert is_schema_current(c) is False
    c.close()


# --- connect_db(existing_only=...) ------------------------------------------------


def test_connect_db_existing_only_raises_when_file_missing(tmp_path):
    missing = tmp_path / "does-not-exist.db"
    with pytest.raises(sqlite3.OperationalError):
        connect_db(str(missing), existing_only=True)


def test_connect_db_existing_only_does_not_create_database(tmp_path):
    missing = tmp_path / "does-not-exist.db"
    with pytest.raises(sqlite3.OperationalError):
        connect_db(str(missing), existing_only=True)
    assert not missing.exists()


def test_connect_db_memory_database_remains_in_memory():
    c1 = connect_db(":memory:")
    c1.execute("CREATE TABLE t (a TEXT)")
    c2 = connect_db(":memory:")
    assert c2.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall() == []
    c1.close()
    c2.close()


def test_connect_db_default_mode_can_create_database(tmp_path):
    path = tmp_path / "new.db"
    assert not path.exists()
    c = connect_db(str(path))
    c.execute("CREATE TABLE t (a TEXT)")
    c.close()
    assert path.exists()


# ---------------------------------------------------------------------------
# Section 16 — list_audit_entries() (Task 4.4)
# ---------------------------------------------------------------------------

# --- Basic listing / joined context -----------------------------------------


def test_list_audit_entries_returns_joined_context(svc, escalate_decision):
    entries = svc.list_audit_entries()
    decision_recorded = next(e for e in entries if e["event_type"] == "decision_recorded")
    assert decision_recorded["agent_id"] == "test-agent"
    assert decision_recorded["action_type"] == "code_write"
    assert decision_recorded["decision"] == "ESCALATE"
    assert decision_recorded["policy_version"] == "2026.06.09"
    assert decision_recorded["overall_risk"] is not None
    assert decision_recorded["rules"] == ["test-rule"]


def test_list_audit_entries_no_filters_returns_all(svc, escalate_decision):
    event_types = {e["event_type"] for e in svc.list_audit_entries()}
    assert "action_recorded" in event_types
    assert "decision_recorded" in event_types


def test_list_audit_entries_empty_database_returns_empty_list(svc):
    assert svc.list_audit_entries() == []


# --- Filters ------------------------------------------------------------------


def test_list_audit_entries_filters_by_agent_id(svc, escalate_decision):
    entries = svc.list_audit_entries(agent_id="test-agent")
    assert len(entries) >= 1
    assert all(e["agent_id"] == "test-agent" for e in entries)


def test_list_audit_entries_agent_filter_excludes_other_agents(svc, escalate_decision):
    assert svc.list_audit_entries(agent_id="someone-else") == []


def test_list_audit_entries_filters_by_action_type(svc, escalate_decision):
    entries = svc.list_audit_entries(action_type="code_write")
    assert len(entries) >= 1
    assert all(e["action_type"] == "code_write" for e in entries)


def test_list_audit_entries_filters_by_decision(svc, escalate_decision):
    entries = svc.list_audit_entries(decision="ESCALATE")
    assert len(entries) >= 1
    assert all(e["decision"] == "ESCALATE" for e in entries)


def test_list_audit_entries_filters_by_since(conn, svc, escalate_decision):
    old_audit_id = str(uuid4())
    conn.execute(
        "INSERT INTO audit_log (audit_id, event_type, actor_type, actor_id, created_at)"
        " VALUES (?, 'policy_reloaded', 'admin', 'admin', '2000-01-01 00:00:00')",
        (old_audit_id,),
    )
    conn.commit()
    since = datetime(2020, 1, 1, tzinfo=timezone.utc)
    filtered_ids = [e["audit_id"] for e in svc.list_audit_entries(since=since)]
    assert old_audit_id not in filtered_ids
    all_ids = [e["audit_id"] for e in svc.list_audit_entries()]
    assert old_audit_id in all_ids


def test_list_audit_entries_combines_filters_with_and(svc, escalate_decision):
    matches = svc.list_audit_entries(
        agent_id="test-agent", action_type="code_write", decision="ESCALATE"
    )
    assert len(matches) >= 1
    no_matches = svc.list_audit_entries(
        agent_id="test-agent", action_type="code_write", decision="ALLOW"
    )
    assert no_matches == []


# --- Filter validation ---------------------------------------------------------


def test_list_audit_entries_rejects_empty_agent_id(svc):
    with pytest.raises(AuditValidationError):
        svc.list_audit_entries(agent_id="   ")


def test_list_audit_entries_rejects_oversized_agent_id(svc):
    with pytest.raises(AuditValidationError):
        svc.list_audit_entries(agent_id="x" * 321)


def test_list_audit_entries_rejects_invalid_action_type(svc):
    with pytest.raises(AuditValidationError):
        svc.list_audit_entries(action_type="not_a_real_type")


def test_list_audit_entries_rejects_invalid_decision(svc):
    with pytest.raises(AuditValidationError):
        svc.list_audit_entries(decision="MAYBE")


def test_list_audit_entries_rejects_legacy_decision_filter_value(svc):
    with pytest.raises(AuditValidationError):
        svc.list_audit_entries(decision="REQUIRE_APPROVAL")


def test_list_audit_entries_rejects_naive_since(svc):
    with pytest.raises(AuditValidationError, match="timezone-aware"):
        svc.list_audit_entries(since=datetime(2026, 1, 1))


def test_list_audit_entries_rejects_invalid_limit(svc):
    with pytest.raises(AuditValidationError):
        svc.list_audit_entries(limit=0)


def test_list_audit_entries_rejects_oversized_limit(svc):
    with pytest.raises(AuditValidationError):
        svc.list_audit_entries(limit=1001)


def test_list_audit_entries_rejects_bool_limit(svc):
    with pytest.raises(AuditValidationError):
        svc.list_audit_entries(limit=True)


def test_list_audit_entries_limit_message_does_not_echo_value(svc):
    marker = "918273645"
    with pytest.raises(AuditValidationError) as exc_info:
        svc.list_audit_entries(limit=int(marker))
    assert marker not in str(exc_info.value)


# --- Sparse events vs dangling references --------------------------------------


def test_list_audit_entries_no_linked_decision_yields_unknown_risk_and_empty_rules(svc, saved_action):
    action_recorded = next(
        e for e in svc.list_audit_entries() if e["event_type"] == "action_recorded"
    )
    assert action_recorded["overall_risk"] is None
    assert action_recorded["rules"] == []
    assert action_recorded["decision"] is None


def test_list_audit_entries_accepts_legitimate_null_references(svc):
    svc.log_policy_reloaded("policy-a", "1.0", "1.1")
    matches = [e for e in svc.list_audit_entries() if e["event_type"] == "policy_reloaded"]
    assert len(matches) == 1
    assert matches[0]["agent_id"] is None
    assert matches[0]["action_type"] is None
    assert matches[0]["decision"] is None
    assert matches[0]["overall_risk"] is None
    assert matches[0]["rules"] == []


def test_list_audit_entries_rejects_missing_joined_action(conn, svc):
    conn.execute("PRAGMA foreign_keys = OFF")
    conn.execute(
        "INSERT INTO audit_log (audit_id, action_id, event_type, actor_type, actor_id, created_at)"
        " VALUES (?, ?, 'action_recorded', 'agent', 'test-agent', ?)",
        (str(uuid4()), "nonexistent-action-id", "2026-01-01 00:00:00"),
    )
    conn.execute("PRAGMA foreign_keys = ON")
    conn.commit()
    with pytest.raises(DatabaseError, match="missing action"):
        svc.list_audit_entries()


def test_list_audit_entries_rejects_missing_joined_decision(conn, svc):
    conn.execute("PRAGMA foreign_keys = OFF")
    conn.execute(
        "INSERT INTO audit_log (audit_id, decision_id, event_type, actor_type, actor_id, created_at)"
        " VALUES (?, ?, 'decision_recorded', 'system', 'voscus', ?)",
        (str(uuid4()), "nonexistent-decision-id", "2026-01-01 00:00:00"),
    )
    conn.execute("PRAGMA foreign_keys = ON")
    conn.commit()
    with pytest.raises(DatabaseError, match="missing decision"):
        svc.list_audit_entries()


# --- Ordering -------------------------------------------------------------------


def test_list_audit_entries_uses_reverse_chain_order(conn, svc, saved_action):
    # Insert a second row directly with a deliberately ANCIENT created_at
    # but the highest rowid (inserted last) — simulates clock skew or
    # backdated imported data. audit_log has no INSERT-blocking trigger
    # (only UPDATE/DELETE), so a raw INSERT is legitimate here.
    conn.execute(
        "INSERT INTO audit_log (audit_id, event_type, actor_type, actor_id, created_at)"
        " VALUES (?, 'policy_reloaded', 'admin', 'admin', '2000-01-01 00:00:00')",
        (str(uuid4()),),
    )
    conn.commit()
    expected_order = [
        row["audit_id"]
        for row in conn.execute("SELECT audit_id FROM audit_log ORDER BY rowid DESC").fetchall()
    ]
    actual_order = [e["audit_id"] for e in svc.list_audit_entries(limit=1000)]
    assert actual_order == expected_order


# --- Schema compatibility --------------------------------------------------------


def test_is_schema_current_false_when_triggered_rules_column_is_missing():
    c = connect_db(":memory:")
    initialize_db(c)
    c.execute("ALTER TABLE decisions DROP COLUMN triggered_rules_json")
    assert is_schema_current(c) is False
    c.close()


# --- Corrupted linked JSON --------------------------------------------------------


def test_list_audit_entries_rejects_corrupted_linked_risk_scores_json(conn, svc, escalate_decision):
    decision_id, _ = escalate_decision
    conn.execute(
        "UPDATE decisions SET risk_scores_json = ? WHERE decision_id = ?", ("{not valid", decision_id)
    )
    conn.commit()
    with pytest.raises(DatabaseError, match="Stored decision risk scores are invalid"):
        svc.list_audit_entries()


def test_list_audit_entries_rejects_corrupted_linked_triggered_rules_json(conn, svc, escalate_decision):
    decision_id, _ = escalate_decision
    conn.execute(
        "UPDATE decisions SET triggered_rules_json = ? WHERE decision_id = ?",
        ("{not valid", decision_id),
    )
    conn.commit()
    with pytest.raises(DatabaseError, match="Stored matched rules are invalid"):
        svc.list_audit_entries()


# --- Audit-native vs joined snapshot preference (fail closed on disagreement) --


def test_audit_log_prefers_hash_covered_decision_snapshot(conn, svc, approval_escalation):
    escalation_id, _, _ = approval_escalation
    svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    resolved = svc.list_audit_entries(limit=1)[0]  # newest = escalation_resolved
    assert resolved["event_type"] == "escalation_resolved"
    audit_native_decision = conn.execute(
        "SELECT decision FROM audit_log WHERE audit_id = ?", (resolved["audit_id"],)
    ).fetchone()["decision"]
    assert audit_native_decision is not None
    assert resolved["decision"] == audit_native_decision == "ESCALATE"
    # risk/rules are NOT natively set on escalation_resolved rows — must
    # come from the joined decision fallback instead.
    assert resolved["overall_risk"] is not None
    assert resolved["rules"] == ["test-rule"]


def test_audit_log_rejects_audit_and_joined_decision_mismatch(conn, svc, escalate_decision):
    decision_id, _ = escalate_decision
    conn.execute("UPDATE decisions SET decision = 'ALLOW' WHERE decision_id = ?", (decision_id,))
    conn.commit()
    with pytest.raises(DatabaseError, match="decision snapshot is inconsistent"):
        svc.list_audit_entries()


def test_audit_log_rejects_audit_and_joined_risk_mismatch(conn, svc, escalate_decision):
    decision_id, _ = escalate_decision
    tampered = json.dumps({"overall_risk": 0.99})
    conn.execute(
        "UPDATE decisions SET risk_scores_json = ? WHERE decision_id = ?", (tampered, decision_id)
    )
    conn.commit()
    with pytest.raises(DatabaseError, match="risk-score snapshot is inconsistent"):
        svc.list_audit_entries()


def test_audit_log_decision_filter_uses_audit_snapshot(conn, svc, escalate_decision):
    decision_id, _ = escalate_decision
    conn.execute("UPDATE decisions SET decision = 'ALLOW' WHERE decision_id = ?", (decision_id,))
    conn.commit()
    # audit_log.decision is still the real 'ESCALATE' — filtering for it
    # must still MATCH and fetch the row (proving the WHERE clause used
    # COALESCE(al.decision, d.decision), not d.decision alone), which then
    # correctly raises via the mismatch check rather than silently
    # returning nothing (which is what filtering on the stale joined
    # value alone would do — hiding the corruption instead of surfacing it).
    with pytest.raises(DatabaseError, match="decision snapshot is inconsistent"):
        svc.list_audit_entries(decision="ESCALATE")


def test_audit_log_decision_filter_does_not_follow_tampered_joined_decision(conn, svc, escalate_decision):
    decision_id, _ = escalate_decision
    conn.execute("UPDATE decisions SET decision = 'ALLOW' WHERE decision_id = ?", (decision_id,))
    conn.commit()
    # Filtering by the fabricated/stale joined value must not match — the
    # audit-native value ("ESCALATE") governs filtering.
    assert svc.list_audit_entries(decision="ALLOW") == []


def test_list_audit_entries_accepts_reformatted_but_equal_risk_snapshot(conn, svc, escalate_decision):
    decision_id, _ = escalate_decision
    row = conn.execute(
        "SELECT risk_scores_json FROM decisions WHERE decision_id = ?", (decision_id,)
    ).fetchone()
    reformatted = json.dumps(json.loads(row["risk_scores_json"]), indent=2, sort_keys=False)
    conn.execute(
        "UPDATE decisions SET risk_scores_json = ? WHERE decision_id = ?", (reformatted, decision_id)
    )
    conn.commit()
    decision_recorded = next(
        e for e in svc.list_audit_entries() if e["event_type"] == "decision_recorded"
    )
    assert decision_recorded["overall_risk"] is not None


def test_list_audit_entries_accepts_reformatted_equal_rule_snapshot(conn, svc, escalate_decision):
    decision_id, _ = escalate_decision
    row = conn.execute(
        "SELECT triggered_rules_json FROM decisions WHERE decision_id = ?", (decision_id,)
    ).fetchone()
    reformatted = json.dumps(json.loads(row["triggered_rules_json"]), indent=2)
    conn.execute(
        "UPDATE decisions SET triggered_rules_json = ? WHERE decision_id = ?",
        (reformatted, decision_id),
    )
    conn.commit()
    decision_recorded = next(
        e for e in svc.list_audit_entries() if e["event_type"] == "decision_recorded"
    )
    assert decision_recorded["rules"] == ["test-rule"]


def test_list_audit_entries_rejects_rule_metadata_mismatch(conn, svc, escalate_decision):
    decision_id, _ = escalate_decision
    # Same rule ID as the audit-native snapshot ("test-rule"), but carrying
    # extra metadata the audit-native plain-string snapshot doesn't have —
    # normalizes to the SAME display ID list while the raw structures
    # genuinely differ, proving the comparison is on the complete decoded
    # structure, not just the post-normalization IDs.
    tampered = json.dumps([{"id": "test-rule", "effect": "WARN"}])
    conn.execute(
        "UPDATE decisions SET triggered_rules_json = ? WHERE decision_id = ?",
        (tampered, decision_id),
    )
    conn.commit()
    with pytest.raises(DatabaseError, match="matched-rules snapshot is inconsistent"):
        svc.list_audit_entries()


# --- Stored canonical value validation --------------------------------------------


def test_list_audit_entries_rejects_invalid_stored_decision(conn, svc, approval_escalation):
    _, decision_id, _ = approval_escalation
    conn.execute("UPDATE decisions SET decision = 'GARBAGE' WHERE decision_id = ?", (decision_id,))
    conn.commit()
    # limit=1 isolates the newest row (escalation_created), which has no
    # audit-native decision to compare against — reaching the later
    # stored-value validation check rather than the mismatch check.
    with pytest.raises(DatabaseError, match="Stored audit decision is invalid"):
        svc.list_audit_entries(limit=1)


def test_list_audit_entries_rejects_legacy_decision_vocabulary(conn, svc, approval_escalation):
    _, decision_id, _ = approval_escalation
    conn.execute(
        "UPDATE decisions SET decision = 'REQUIRE_APPROVAL' WHERE decision_id = ?", (decision_id,)
    )
    conn.commit()
    with pytest.raises(DatabaseError, match="Stored audit decision is invalid"):
        svc.list_audit_entries(limit=1)


def test_list_audit_entries_rejects_invalid_stored_action_type(conn, svc, saved_action):
    action_id, _ = saved_action
    conn.execute("UPDATE actions SET action_type = 'not_a_real_type' WHERE action_id = ?", (action_id,))
    conn.commit()
    with pytest.raises(DatabaseError, match="Stored action type is invalid"):
        svc.list_audit_entries()


# --- connect_db(read_only=...) ----------------------------------------------------


def test_connect_db_read_only_rejects_write(tmp_path):
    db_file = tmp_path / "voscus.db"
    setup_conn = connect_db(str(db_file))
    initialize_db(setup_conn)
    setup_conn.close()

    ro_conn = connect_db(str(db_file), existing_only=True, read_only=True)
    try:
        with pytest.raises(sqlite3.OperationalError):
            ro_conn.execute(
                "INSERT INTO actions (action_id, timestamp, agent_id, action_type,"
                " target_system, target_resource, payload_json)"
                " VALUES ('x', 'x', 'x', 'code_write', 'x', 'x', '{}')"
            )
    finally:
        ro_conn.close()


def test_connect_db_read_only_requires_existing_only():
    with pytest.raises(ValueError, match="existing_only"):
        connect_db(":memory:", read_only=True)


# --- _human_review_from_json --------------------------------------------------------


def test_human_review_from_json_normalizes_legacy_shape():
    raw = json.dumps({"human_id": "alice", "decision": "approved", "feedback": "ok"})
    assert _human_review_from_json(raw) == {
        "outcome": "approved",
        "reviewed_by": "alice",
        "reviewer_identity_source": "legacy_unspecified",
        "reason": "ok",
    }


def test_human_review_from_json_normalizes_current_shape():
    raw = json.dumps({
        "reviewer": "bob", "decision": "rejected", "feedback": "no",
        "reviewer_identity_source": "cli_self_asserted",
    })
    assert _human_review_from_json(raw) == {
        "outcome": "rejected",
        "reviewed_by": "bob",
        "reviewer_identity_source": "cli_self_asserted",
        "reason": "no",
    }


def test_audit_log_accepts_cli_self_asserted_with_no_reviewer():
    """A real resolve_approval() call made WITHOUT --reviewed-by persists
    exactly this shape (reviewer: null, reviewer_identity_source still
    "cli_self_asserted") — must decode successfully, not raise."""
    raw = json.dumps({
        "reviewer": None, "decision": "approved", "feedback": "ok",
        "reviewer_identity_source": "cli_self_asserted",
    })
    result = _human_review_from_json(raw)
    assert result["reviewed_by"] is None
    assert result["reviewer_identity_source"] == "cli_self_asserted"


def test_audit_log_legacy_reviewer_source_is_unspecified():
    raw = json.dumps({"human_id": "carol", "decision": "approved", "feedback": None})
    assert _human_review_from_json(raw)["reviewer_identity_source"] == "legacy_unspecified"


def test_human_review_from_json_not_provided_when_no_reviewer():
    raw = json.dumps({"decision": "approved", "feedback": None})
    result = _human_review_from_json(raw)
    assert result["reviewer_identity_source"] == "not_provided"
    assert result["reviewed_by"] is None


def test_human_review_from_json_none_returns_none():
    assert _human_review_from_json(None) is None


def test_human_review_from_json_rejects_malformed_json():
    with pytest.raises(DatabaseError):
        _human_review_from_json("{not valid")


def test_human_review_from_json_rejects_non_dict():
    with pytest.raises(DatabaseError):
        _human_review_from_json(json.dumps([1, 2, 3]))


def test_human_review_from_json_rejects_non_string_feedback():
    raw = json.dumps({
        "reviewer": "alice", "decision": "approved", "feedback": 123,
        "reviewer_identity_source": "cli_self_asserted",
    })
    with pytest.raises(DatabaseError):
        _human_review_from_json(raw)


def test_audit_log_rejects_mixed_review_shapes():
    raw = json.dumps({
        "reviewer": "alice", "human_id": "alice",
        "reviewer_identity_source": "cli_self_asserted", "decision": "approved",
    })
    with pytest.raises(DatabaseError, match="shapes are mixed"):
        _human_review_from_json(raw)


def test_audit_log_rejects_current_reviewer_without_identity_source():
    raw = json.dumps({"reviewer": "alice", "decision": "approved"})
    with pytest.raises(DatabaseError, match="is incomplete"):
        _human_review_from_json(raw)


def test_audit_log_rejects_identity_source_without_reviewer_field():
    raw = json.dumps({"reviewer_identity_source": "cli_self_asserted", "decision": "approved"})
    with pytest.raises(DatabaseError, match="Stored current human review is invalid"):
        _human_review_from_json(raw)


@pytest.mark.parametrize("bad_outcome", ["cancelled", [], {}, True, 123])
def test_audit_log_rejects_invalid_review_outcome(bad_outcome):
    with pytest.raises(DatabaseError, match="outcome is invalid"):
        _human_review_from_json(json.dumps({"decision": bad_outcome}))


@pytest.mark.parametrize("bad_value", [[], {}, True, 123])
def test_audit_log_rejects_invalid_reviewer_type(bad_value):
    raw = json.dumps({
        "reviewer": bad_value, "decision": "approved",
        "reviewer_identity_source": "cli_self_asserted",
    })
    with pytest.raises(DatabaseError):
        _human_review_from_json(raw)


@pytest.mark.parametrize("bad_source", ["unknown_source", [], {}, True, 123])
def test_audit_log_rejects_invalid_identity_source(bad_source):
    raw = json.dumps({
        "reviewer": "alice", "decision": "approved", "reviewer_identity_source": bad_source,
    })
    with pytest.raises(DatabaseError, match="identity source is invalid"):
        _human_review_from_json(raw)
