"""Approval expiration: projected on read, materialized only on mutation.

**Announced change.** Reads used to expire a due approval by *writing* to it --
a sweep on every list and detail GET. That made a read take a write transaction
and append to the audit chain, and, because it re-ran per page, it inserted rows
into an ``expired`` result set mid-traversal at their immutable ``created_at``
position, where a cursor had already passed: the read caused its own omission.

Expiry is now **projected** on read (``effective_status``) and **materialized**
only on the authorized mutation paths. The tests below pin both halves, because
either alone would be a regression: a read that writes is the defect, and a
mutation that does not fail closed on a due approval is a security hole.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from voscus.agent_runtime import ApprovalWaiter, ExecutionExpiredError
from voscus.approvals.expiration import expiration_fields, is_expired
from voscus.db.errors import ApprovalExpiredError
from voscus.db.service import DatabaseService
from voscus.db.store import expire_escalation_if_due
from uuid import uuid4

from tests.agent_runtime_support import new_conn
from tests.factories import make_action, make_policy_set
from voscus.engine.orchestrator import evaluate_action
from tests.approvals_support import headers, make_app, seed, seed_at


def _seed_past_due(svc, workspace: Path) -> str:
    """A pending approval raised in 2000 with a deadline that has long passed."""
    return seed_at(
        svc, workspace,
        created_at="2000-01-01 00:00:00", expires_at="2000-01-01 00:05:00",
    )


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


def _expired_events(svc, eid: str) -> int:
    return svc.connection.execute(
        "SELECT COUNT(*) c FROM audit_log WHERE escalation_id=? "
        "AND event_type='approval_expired'",
        (eid,),
    ).fetchone()["c"]


def test_past_due_reads_as_expired_and_blocks_approve(tmp_path: Path):
    """Projection, not a sweep -- and the mutation path still fails closed."""
    app = make_app(ttl=300)
    svc = app.config["VOSCUS_DB_SERVICE"]
    eid = _seed_past_due(svc, tmp_path)

    detail = app.test_client().get(f"/approvals/{eid}", headers=headers()).get_json()
    assert detail["status"] == "expired"
    assert detail["expiration"]["expired"] is True
    assert detail["expiration"]["remaining_seconds"] == 0

    # approve/reject/cancel of an expired approval fail closed with 409.
    for verb in ("approve", "reject", "cancel"):
        resp = app.test_client().post(
            f"/approvals/{eid}/{verb}", json={}, headers=headers()
        )
        assert resp.status_code == 409
        assert resp.get_json()["error"]["code"] == "approval_expired"


def test_a_detail_read_of_a_due_approval_writes_nothing(tmp_path: Path):
    """The defect this change removes: a GET must not mutate.

    The stored column is asserted UNCHANGED, not merely the audit count -- a
    sweep that wrote the row but skipped its event would still be a read that
    writes.
    """
    app = make_app(ttl=300)
    svc = app.config["VOSCUS_DB_SERVICE"]
    eid = _seed_past_due(svc, tmp_path)
    before = svc.connection.execute("SELECT COUNT(*) c FROM audit_log").fetchone()["c"]

    app.test_client().get(f"/approvals/{eid}", headers=headers())
    app.test_client().get(f"/approvals/{eid}", headers=headers())

    assert _expired_events(svc, eid) == 0
    assert svc.connection.execute("SELECT COUNT(*) c FROM audit_log").fetchone()["c"] == before
    assert svc.connection.execute(
        "SELECT status FROM escalations WHERE escalation_id=?", (eid,),
    ).fetchone()["status"] == "pending"
    assert svc.verify_audit_chain().valid


def test_a_list_read_of_a_due_approval_writes_nothing(tmp_path: Path):
    """Same guarantee on the list path, which swept UNBOUNDED by page size."""
    app = make_app(ttl=300)
    svc = app.config["VOSCUS_DB_SERVICE"]
    eid = _seed_past_due(svc, tmp_path)
    before = svc.connection.execute("SELECT COUNT(*) c FROM audit_log").fetchone()["c"]

    app.test_client().get("/approvals?status=expired", headers=headers())

    assert _expired_events(svc, eid) == 0
    assert svc.connection.execute("SELECT COUNT(*) c FROM audit_log").fetchone()["c"] == before


def test_a_due_approval_is_listed_as_expired_and_not_as_pending(tmp_path: Path):
    """Filter and body share one projection, so they cannot disagree.

    Without the projection a due-but-unswept approval is selected by neither
    filter (stored `pending`, deadline passed) or, worse, listed under `pending`.
    """
    app = make_app(ttl=300)
    svc = app.config["VOSCUS_DB_SERVICE"]
    eid = _seed_past_due(svc, tmp_path)
    client = app.test_client()

    expired = client.get("/approvals?status=expired", headers=headers()).get_json()
    pending = client.get("/approvals?status=pending", headers=headers()).get_json()

    listed = {item["approval_id"]: item for item in expired["approvals"]}
    assert eid in listed
    assert listed[eid]["status"] == "expired"
    assert eid not in {item["approval_id"] for item in pending["approvals"]}


def test_the_list_and_detail_surfaces_report_the_same_status(tmp_path: Path):
    """One projection, two endpoints -- the disagreement this change prevents."""
    app = make_app(ttl=300)
    svc = app.config["VOSCUS_DB_SERVICE"]
    eid = _seed_past_due(svc, tmp_path)
    client = app.test_client()

    listed = next(
        item for item in
        client.get("/approvals?status=expired", headers=headers()).get_json()["approvals"]
        if item["approval_id"] == eid
    )
    detail = client.get(f"/approvals/{eid}", headers=headers()).get_json()

    assert listed["status"] == detail["status"] == "expired"


def test_resolving_a_due_approval_materializes_exactly_one_event(tmp_path: Path):
    """Materialization moved to the mutation path; it did not disappear.

    The idempotent-CAS property the old sweep was tested for still holds, on the
    surface that is actually authorized to write.
    """
    app = make_app(ttl=300)
    svc = app.config["VOSCUS_DB_SERVICE"]
    eid = _seed_past_due(svc, tmp_path)

    for _ in range(2):
        resp = app.test_client().post(
            f"/approvals/{eid}/approve", json={}, headers=headers()
        )
        assert resp.status_code == 409

    assert _expired_events(svc, eid) == 1
    assert svc.connection.execute(
        "SELECT status FROM escalations WHERE escalation_id=?", (eid,),
    ).fetchone()["status"] == "expired"
    assert svc.verify_audit_chain().valid


def test_service_approve_of_past_due_raises_expired(tmp_path: Path):
    conn = new_conn(tmp_path)
    svc = DatabaseService(conn, approval_ttl_seconds=300)
    eid = _seed_past_due(svc, tmp_path)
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
    eid = _seed_past_due(svc, tmp_path)
    # The waiter's own lazy sweep must flip the row to EXPIRED and raise (no operator).
    with pytest.raises(ExecutionExpiredError):
        ApprovalWaiter(conn).wait(eid, timeout=5, poll_interval=1)
    assert conn.execute(
        "SELECT status FROM escalations WHERE escalation_id=?", (eid,)
    ).fetchone()["status"] == "expired"
