"""Approval expiration tests (opt-in TTL, lazy CAS-safe sweep, fail-closed)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from voscus.agent_runtime import ApprovalWaiter, ExecutionExpiredError
from voscus.approvals.expiration import expiration_fields, is_expired
from voscus.db.errors import ApprovalExpiredError
from voscus.db.service import DatabaseService
from voscus.db.store import expire_escalation_if_due
from tests.agent_runtime_support import new_conn
from tests.approvals_support import headers, make_app, seed


def _backdate(conn, escalation_id: str) -> None:
    """Move the escalation fully into the past so it is due (created_at <= expires_at)."""
    conn.execute(
        "UPDATE escalations SET created_at='2000-01-01 00:00:00', "
        "expires_at='2000-01-01 00:05:00' WHERE escalation_id=?",
        (escalation_id,),
    )
    conn.commit()


# ---------------------------------------------------------------------------
# TTL disabled (default) — nothing expires, behavior unchanged
# ---------------------------------------------------------------------------


def test_ttl_disabled_never_stamps_expiry(tmp_path: Path):
    app = make_app()  # no TTL
    svc = app.config["VOSCUS_DB_SERVICE"]
    eid = seed(svc, tmp_path)
    row = svc.connection.execute(
        "SELECT expires_at FROM escalations WHERE escalation_id=?", (eid,)
    ).fetchone()
    assert row["expires_at"] is None
    detail = app.test_client().get(f"/approvals/{eid}", headers=headers()).get_json()
    assert detail["expiration"] == {
        "created_at": detail["expiration"]["created_at"],
        "expires_at": None,
        "remaining_seconds": None,
        "expired": False,
    }


# ---------------------------------------------------------------------------
# TTL configured — expiry stamped and surfaced
# ---------------------------------------------------------------------------


def test_ttl_configured_stamps_and_surfaces(tmp_path: Path):
    app = make_app(ttl=300)
    svc = app.config["VOSCUS_DB_SERVICE"]
    eid = seed(svc, tmp_path)
    row = svc.connection.execute(
        "SELECT expires_at FROM escalations WHERE escalation_id=?", (eid,)
    ).fetchone()
    assert row["expires_at"] is not None
    detail = app.test_client().get(f"/approvals/{eid}", headers=headers()).get_json()
    assert detail["expiration"]["expires_at"] is not None
    assert 0 < detail["expiration"]["remaining_seconds"] <= 300
    assert detail["expiration"]["expired"] is False


def test_past_due_expires_lazily_and_blocks_approve(tmp_path: Path):
    app = make_app(ttl=300)
    svc = app.config["VOSCUS_DB_SERVICE"]
    eid = seed(svc, tmp_path)
    _backdate(svc.connection, eid)

    # GET triggers the lazy sweep -> the row is now expired.
    detail = app.test_client().get(f"/approvals/{eid}", headers=headers()).get_json()
    assert detail["status"] == "expired"
    assert detail["expiration"]["expired"] is True
    assert detail["expiration"]["remaining_seconds"] == 0

    # approve/reject/cancel of an expired approval fail closed with 409.
    for verb in ("approve", "reject", "cancel"):
        resp = app.test_client().post(
            f"/approvals/{eid}/{verb}", json={"reviewer": "op"}, headers=headers()
        )
        assert resp.status_code == 409
        assert resp.get_json()["error"]["code"] == "approval_expired"


def test_expiry_records_single_audit_event_and_keeps_chain_valid(tmp_path: Path):
    app = make_app(ttl=300)
    svc = app.config["VOSCUS_DB_SERVICE"]
    eid = seed(svc, tmp_path)
    _backdate(svc.connection, eid)
    # Two GETs; the sweep must record exactly one approval_expired event (idempotent CAS).
    app.test_client().get(f"/approvals/{eid}", headers=headers())
    app.test_client().get(f"/approvals/{eid}", headers=headers())
    count = svc.connection.execute(
        "SELECT COUNT(*) c FROM audit_log WHERE escalation_id=? AND event_type='approval_expired'",
        (eid,),
    ).fetchone()["c"]
    assert count == 1
    assert svc.verify_audit_chain().valid


def test_service_approve_of_past_due_raises_expired(tmp_path: Path):
    conn = new_conn(tmp_path)
    svc = DatabaseService(conn, approval_ttl_seconds=300)
    eid = seed(svc, tmp_path)
    _backdate(conn, eid)
    with pytest.raises(ApprovalExpiredError):
        svc.resolve_approval(approval_id=eid, outcome="approved", reason="x")


# ---------------------------------------------------------------------------
# Boundary + pure projection
# ---------------------------------------------------------------------------


def test_is_expired_boundary():
    now = datetime(2026, 7, 29, 12, 0, 0, tzinfo=timezone.utc)
    assert is_expired("pending", now, now=now) is True          # now == expires_at
    assert is_expired("pending", None, now=now) is False        # no expiry
    earlier = datetime(2026, 7, 29, 11, 59, 59, tzinfo=timezone.utc)
    later = datetime(2026, 7, 29, 12, 0, 1, tzinfo=timezone.utc)
    assert is_expired("pending", later, now=now) is False
    assert is_expired("pending", earlier, now=now) is True


def test_remaining_seconds_floors_at_zero():
    now = datetime(2026, 7, 29, 12, 0, 0, tzinfo=timezone.utc)
    past = datetime(2026, 7, 29, 11, 0, 0, tzinfo=timezone.utc)
    fields = expiration_fields(status="pending", created_at=past, expires_at=past, now=now)
    assert fields["remaining_seconds"] == 0
    assert fields["expired"] is True


# ---------------------------------------------------------------------------
# Waiter lazily expires a blocked runtime
# ---------------------------------------------------------------------------


def test_waiter_expires_and_raises(tmp_path: Path):
    conn = new_conn(tmp_path)
    svc = DatabaseService(conn, approval_ttl_seconds=300)
    eid = seed(svc, tmp_path)
    _backdate(conn, eid)
    # The waiter's own lazy sweep must flip the row to EXPIRED and raise (no operator).
    with pytest.raises(ExecutionExpiredError):
        ApprovalWaiter(conn).wait(eid, timeout=5, poll_interval=1)
    assert conn.execute(
        "SELECT status FROM escalations WHERE escalation_id=?", (eid,)
    ).fetchone()["status"] == "expired"
