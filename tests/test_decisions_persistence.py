"""Integration tests for /decisions DB persistence (C.2)."""

from __future__ import annotations

import sqlite3
import uuid
from unittest.mock import patch

import pytest

from tests.factories import make_action_dict
from voscus.app import create_app
from voscus.config import Config


class PersistenceTestConfig(Config):
    TESTING = True
    VOSCUS_AGENT_KEYS = {"test-key": "test-agent"}
    VOSCUS_ADMIN_KEY = "admin-secret"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_DB_PATH = ":memory:"
    MAX_CONTENT_LENGTH = 1_048_576


def _setup():
    app = create_app(PersistenceTestConfig)
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    return client, conn


def _block_payload():
    return {
        "action": make_action_dict(
            agent_id="test-agent",
            action_type="code_write",
            target_system="github",
            payload={"raw_action": "force_push", "branch": "main"},
        )
    }


def _approval_payload():
    # triggers approval-cloud-iam-change → ESCALATE
    return {
        "action": make_action_dict(
            agent_id="test-agent",
            action_type="permission_grant",
            target_system="cloud",
        )
    }


def _headers():
    return {
        "X-Voscus-API-Key": "test-key",
        "Idempotency-Key": f"idem-{uuid.uuid4()}",
    }


# ── Basic persistence ─────────────────────────────────────────────────────────


def test_post_decisions_creates_action_row():
    client, conn = _setup()
    response = client.post("/decisions", json=_block_payload(), headers=_headers())
    assert response.status_code == 200
    row = conn.execute("SELECT * FROM actions").fetchone()
    assert row is not None
    assert row["agent_id"] == "test-agent"
    assert row["action_type"] == "code_write"


def test_post_decisions_creates_decision_row():
    client, conn = _setup()
    response = client.post("/decisions", json=_block_payload(), headers=_headers())
    assert response.status_code == 200
    row = conn.execute("SELECT * FROM decisions").fetchone()
    assert row is not None
    assert row["decision"] == "BLOCK"


def test_post_decisions_creates_audit_log_rows():
    client, conn = _setup()
    response = client.post("/decisions", json=_block_payload(), headers=_headers())
    assert response.status_code == 200
    rows = conn.execute(
        "SELECT event_type FROM audit_log ORDER BY created_at, audit_id"
    ).fetchall()
    event_types = [r["event_type"] for r in rows]
    assert "action_recorded" in event_types
    assert "decision_recorded" in event_types


def test_post_decisions_creates_escalation_row_for_require_approval():
    client, conn = _setup()
    response = client.post("/decisions", json=_approval_payload(), headers=_headers())
    assert response.status_code == 200
    body = response.get_json()
    assert body["decision"] == "ESCALATE"
    esc = conn.execute("SELECT * FROM escalations").fetchone()
    assert esc is not None
    assert esc["status"] == "pending"
    assert esc["role"] == "admin"


def test_200_response_guarantees_persistence():
    """A 200 response means the decision is durable — all tables must have rows."""
    client, conn = _setup()
    response = client.post("/decisions", json=_block_payload(), headers=_headers())
    assert response.status_code == 200
    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] >= 2


# ── Transient persistence failure → resumable 503, never 200 ─────────────────


def test_persistence_failure_returns_resumable_503_not_200():
    client, conn = _setup()
    with patch(
        "voscus.db.service.record_action",
        side_effect=sqlite3.OperationalError("simulated disk full"),
    ):
        response = client.post("/decisions", json=_block_payload(), headers=_headers())
    assert response.status_code == 503
    assert response.get_json()["error"]["code"] == "persistence_unavailable"


# ── Rollback matrix ───────────────────────────────────────────────────────────


def test_action_recorded_audit_failure_rolls_back_everything():
    """Failure at the very first audit event rolls back the action row too."""
    client, conn = _setup()
    with patch(
        "voscus.db.service.append_audit_event",
        side_effect=sqlite3.OperationalError("audit failure"),
    ):
        response = client.post("/decisions", json=_block_payload(), headers=_headers())
    assert response.status_code == 503
    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM escalations").fetchone()[0] == 0


def test_persistence_failure_rolls_back_partial_writes():
    """Failure mid-transaction (at record_decision) rolls back the action row."""
    client, conn = _setup()
    with patch(
        "voscus.db.service.record_decision",
        side_effect=sqlite3.OperationalError("simulated failure"),
    ):
        response = client.post("/decisions", json=_block_payload(), headers=_headers())
    assert response.status_code == 503
    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == 0


def test_decision_recorded_audit_failure_rolls_back_everything():
    """Failure at the second audit event rolls back all prior writes in the transaction."""
    client, conn = _setup()
    # First call (action_recorded) returns a valid audit_id; second call raises.
    with patch(
        "voscus.db.service.append_audit_event",
        side_effect=["audit-id-action", sqlite3.OperationalError("decision audit fail")],
    ):
        response = client.post("/decisions", json=_block_payload(), headers=_headers())
    assert response.status_code == 503
    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM escalations").fetchone()[0] == 0


def test_escalation_creation_failure_rolls_back_everything():
    """Failure at the last step (create_escalation) rolls back all prior writes."""
    client, conn = _setup()
    with patch(
        "voscus.db.service.create_escalation",
        side_effect=sqlite3.OperationalError("escalation fail"),
    ):
        response = client.post("/decisions", json=_approval_payload(), headers=_headers())
    assert response.status_code == 503
    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM escalations").fetchone()[0] == 0


# ── Evaluation failure isolation ──────────────────────────────────────────────


def test_evaluation_failure_does_not_write_to_db():
    from voscus.engine.risk_engine import RiskEngineError

    client, conn = _setup()
    with patch(
        "voscus.routes.decisions.evaluate_action",
        side_effect=RiskEngineError("simulated engine failure"),
    ):
        response = client.post("/decisions", json=_block_payload(), headers=_headers())
    assert response.status_code == 500
    assert response.get_json()["error"]["code"] == "engine_error"
    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0


# ── Error containment ─────────────────────────────────────────────────────────


def test_persistence_error_does_not_leak_db_exception_text():
    client, conn = _setup()
    with patch(
        "voscus.db.service.record_action",
        side_effect=sqlite3.OperationalError("internal-secret-disk-path"),
    ):
        response = client.post("/decisions", json=_block_payload(), headers=_headers())
    body_str = str(response.get_json())
    assert "internal-secret-disk-path" not in body_str
    assert "sqlite3" not in body_str.lower()


# ── Decision Contract (Group B) ───────────────────────────────────────────────


def test_decisions_persistence_stores_policy_version():
    client, conn = _setup()
    response = client.post("/decisions", json=_block_payload(), headers=_headers())
    assert response.status_code == 200
    row = conn.execute("SELECT policy_version FROM decisions").fetchone()
    assert row is not None
    assert isinstance(row["policy_version"], str)
    assert row["policy_version"] != ""
    assert row["policy_version"] != "unknown"


def test_decision_audit_log_includes_policy_version():
    import json as _json

    client, conn = _setup()
    response = client.post("/decisions", json=_block_payload(), headers=_headers())
    assert response.status_code == 200
    rows = conn.execute(
        "SELECT metadata_json FROM audit_log ORDER BY created_at, audit_id"
    ).fetchall()
    assert len(rows) >= 2
    for row in rows[:2]:
        meta = _json.loads(row["metadata_json"])
        assert "policy_version" in meta
        assert meta["policy_version"] != ""


# ── Audit Hash Chain ──────────────────────────────────────────────────────────


def test_decision_audit_metadata_contains_reasons():
    import json as _json

    client, conn = _setup()
    response = client.post("/decisions", json=_block_payload(), headers=_headers())
    assert response.status_code == 200
    row = conn.execute(
        "SELECT metadata_json FROM audit_log WHERE event_type = 'decision_recorded'"
    ).fetchone()
    assert row is not None
    meta = _json.loads(row["metadata_json"])
    assert "reasons" in meta
    assert isinstance(meta["reasons"], list)


def test_decision_audit_metadata_contains_policy_version_request_id_scan_reason_and_reasons():
    import json as _json
    client, conn = _setup()
    response = client.post(
        "/decisions",
        json=_block_payload(),
        headers={**_headers(), "X-Request-ID": "test-request-123"},
    )
    assert response.status_code == 200
    row = conn.execute(
        "SELECT metadata_json FROM audit_log WHERE event_type = 'decision_recorded'"
    ).fetchone()
    assert row is not None
    meta = _json.loads(row["metadata_json"])
    assert "policy_version" in meta
    assert meta["request_id"] == "test-request-123"
    assert "payload_scan_stop_reason" in meta
    assert "reasons" in meta
    assert isinstance(meta["reasons"], list)


# ── facts_source provenance ───────────────────────────────────────────────────


def test_unverified_facts_source_persists_and_round_trips():
    """The /decisions response and the decision_recorded audit metadata carry
    the SAME facts_source value — agreement is structural, because the route
    passes the complete EvaluationResult to persistence."""
    import json as _json

    client, conn = _setup()
    response = client.post("/decisions", json=_block_payload(), headers=_headers())
    assert response.status_code == 200

    body = response.get_json()
    assert body["facts_source"] == "unverified_input"  # agent self-report path

    row = conn.execute(
        "SELECT metadata_json FROM audit_log WHERE event_type = 'decision_recorded'"
    ).fetchone()
    assert row is not None
    meta = _json.loads(row["metadata_json"])
    assert meta["facts_source"] == body["facts_source"] == "unverified_input"
