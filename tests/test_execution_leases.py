"""Durable general-execution ownership, deadlines, heartbeats, and fencing."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from tests.factories import make_action, make_policy_set
from voscus.db.errors import (
    ExecutionDeadlineExceededError,
    ExecutionLeaseBusyError,
    ExecutionLeaseFencedError,
    ExecutionOutcomeUnknownError,
)
from voscus.db.execution_service import ExecutionService
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db, initialize_db
from voscus.engine.orchestrator import evaluate_action
from voscus.reconcile import Reconciler

NOW = datetime(2026, 8, 1, 12, 0, tzinfo=UTC)


def _authorized(conn):
    db = DatabaseService(conn)
    service = ExecutionService(conn)
    action = make_action(id=uuid.uuid4())
    evaluation = evaluate_action(action=action, policy_set=make_policy_set())
    action_id, decision_id, _ = db.persist_evaluation(action, evaluation, "lease-seed")
    execution = service.create_execution(
        action_id=action_id, decision_id=decision_id,
        executor_type="test", executor_id="worker", request_id="lease-exec",
        idempotency_key="idem-lease-exec",
    )
    service.authorize_execution(execution.execution_id, now=NOW)
    return service, execution.execution_id


def test_claim_heartbeat_and_terminal_transition_are_durable_and_clear_owner():
    conn = connect_db(":memory:")
    initialize_db(conn)
    service, execution_id = _authorized(conn)
    lease = service.claim_execution(
        execution_id, lease_owner="worker-a", lease_seconds=30,
        deadline_seconds=120, now=NOW,
    )
    assert lease.fencing_token == 1
    renewed = service.heartbeat_execution(
        lease, lease_seconds=60, now=NOW + timedelta(seconds=10)
    )
    assert renewed.lease_expires_at == NOW + timedelta(seconds=70)
    service.start_execution(execution_id, lease=renewed, now=NOW + timedelta(seconds=11))
    service.complete_execution(
        execution_id, lease=renewed, result_summary="done",
        now=NOW + timedelta(seconds=12),
    )
    row = conn.execute(
        "SELECT status, lease_owner, lease_expires_at, heartbeat_at, "
        "fencing_token, execution_deadline_at FROM executions WHERE execution_id = ?",
        (execution_id,),
    ).fetchone()
    assert row["status"] == "succeeded"
    assert row["lease_owner"] is None and row["lease_expires_at"] is None
    assert row["heartbeat_at"] is not None
    assert row["fencing_token"] == 1 and row["execution_deadline_at"] is not None
    conn.close()


def test_expired_authorized_owner_is_fenced_and_only_replacement_can_start():
    conn = connect_db(":memory:")
    initialize_db(conn)
    service, execution_id = _authorized(conn)
    old = service.claim_execution(
        execution_id, lease_owner="worker-a", lease_seconds=5,
        deadline_seconds=120, now=NOW,
    )
    replacement = service.claim_execution(
        execution_id, lease_owner="worker-b", lease_seconds=30,
        deadline_seconds=120, now=NOW + timedelta(seconds=6),
    )
    assert replacement.fencing_token == old.fencing_token + 1
    with pytest.raises(ExecutionLeaseFencedError):
        service.start_execution(
            execution_id, lease=old, now=NOW + timedelta(seconds=7)
        )
    started = service.start_execution(
        execution_id, lease=replacement, now=NOW + timedelta(seconds=7)
    )
    assert started.status.value == "executing"
    conn.close()


def test_expired_executing_work_is_never_reclaimed_for_redispatch():
    conn = connect_db(":memory:")
    initialize_db(conn)
    service, execution_id = _authorized(conn)
    lease = service.claim_execution(
        execution_id, lease_owner="worker-a", lease_seconds=5,
        deadline_seconds=120, now=NOW,
    )
    service.start_execution(execution_id, lease=lease, now=NOW + timedelta(seconds=1))
    with pytest.raises(ExecutionOutcomeUnknownError):
        service.claim_execution(
            execution_id, lease_owner="worker-b", now=NOW + timedelta(seconds=6)
        )
    assert service.get_execution(execution_id).status.value == "executing"
    conn.close()


def test_live_executing_work_cannot_be_reclaimed_even_by_the_same_owner():
    conn = connect_db(":memory:")
    initialize_db(conn)
    service, execution_id = _authorized(conn)
    lease = service.claim_execution(
        execution_id, lease_owner="worker-a", lease_seconds=30,
        deadline_seconds=120, now=NOW,
    )
    service.start_execution(execution_id, lease=lease, now=NOW + timedelta(seconds=1))
    with pytest.raises(ExecutionOutcomeUnknownError):
        service.claim_execution(
            execution_id, lease_owner="worker-a", now=NOW + timedelta(seconds=2)
        )
    conn.close()


def test_heartbeat_is_fenced_and_never_crosses_absolute_deadline():
    conn = connect_db(":memory:")
    initialize_db(conn)
    service, execution_id = _authorized(conn)
    old = service.claim_execution(
        execution_id, lease_owner="worker-a", lease_seconds=5,
        deadline_seconds=20, now=NOW,
    )
    replacement = service.claim_execution(
        execution_id, lease_owner="worker-b", lease_seconds=30,
        deadline_seconds=200, now=NOW + timedelta(seconds=6),
    )
    assert replacement.lease_expires_at == NOW + timedelta(seconds=20)
    with pytest.raises(ExecutionLeaseFencedError):
        service.heartbeat_execution(old, now=NOW + timedelta(seconds=7))
    with pytest.raises(ExecutionDeadlineExceededError):
        service.heartbeat_execution(replacement, now=NOW + timedelta(seconds=20))
    conn.close()


def test_live_owner_excludes_concurrent_claimants(tmp_path):
    db_path = str(tmp_path / "execution-lease-race.db")
    setup = connect_db(db_path)
    initialize_db(setup)
    _service, execution_id = _authorized(setup)
    setup.close()
    barrier = threading.Barrier(2)
    outcomes = []

    def compete(owner):
        conn = connect_db(db_path)
        service = ExecutionService(conn)
        barrier.wait()
        try:
            outcomes.append(service.claim_execution(
                execution_id, lease_owner=owner, now=NOW
            ).lease_owner)
        except ExecutionLeaseBusyError:
            outcomes.append("busy")
        finally:
            conn.close()

    threads = [threading.Thread(target=compete, args=(owner,))
               for owner in ("worker-a", "worker-b")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    assert outcomes.count("busy") == 1
    assert len([value for value in outcomes if value.startswith("worker-")]) == 1


def test_reconciler_quarantines_expired_executing_work_without_redispatch():
    conn = connect_db(":memory:")
    initialize_db(conn)
    service, execution_id = _authorized(conn)
    lease = service.claim_execution(
        execution_id, lease_owner="dead-worker", lease_seconds=5,
        deadline_seconds=120, now=NOW,
    )
    service.start_execution(execution_id, lease=lease, now=NOW + timedelta(seconds=1))
    result = Reconciler(conn, clock=lambda: NOW + timedelta(seconds=6)).sweep()
    assert result.marked_unknown == 1
    assert service.get_execution(execution_id).status.value == "unknown"
    conn.close()


def test_stale_owner_cannot_finalize_after_its_fencing_token_changes():
    conn = connect_db(":memory:")
    initialize_db(conn)
    service, execution_id = _authorized(conn)
    lease = service.claim_execution(
        execution_id, lease_owner="worker-a", lease_seconds=30,
        deadline_seconds=120, now=NOW,
    )
    service.start_execution(execution_id, lease=lease, now=NOW + timedelta(seconds=1))
    with conn:
        conn.execute(
            "UPDATE executions SET lease_owner='worker-b', fencing_token=fencing_token+1 "
            "WHERE execution_id = ?", (execution_id,),
        )
    with pytest.raises(ExecutionLeaseFencedError):
        service.complete_execution(
            execution_id, lease=lease, result_summary="stale success",
            now=NOW + timedelta(seconds=2),
        )
    assert service.get_execution(execution_id).status.value == "executing"
    events = conn.execute(
        "SELECT metadata_json FROM audit_log WHERE execution_id = ? "
        "AND event_type = 'execution_transition_rejected'",
        (execution_id,),
    ).fetchall()
    assert any(
        json.loads(row["metadata_json"])["reason_code"] == "stale_execution_lease"
        for row in events
    )
    conn.close()


def test_reconciler_cancels_authorized_execution_past_absolute_deadline():
    conn = connect_db(":memory:")
    initialize_db(conn)
    service, execution_id = _authorized(conn)
    service.claim_execution(
        execution_id, lease_owner="dead-worker", lease_seconds=30,
        deadline_seconds=5, now=NOW,
    )
    result = Reconciler(conn, clock=lambda: NOW + timedelta(seconds=6)).sweep()
    assert result.abandoned == 1
    execution = service.get_execution(execution_id)
    assert execution.status.value == "cancelled"
    assert execution.cancellation_reason == "execution_deadline_elapsed"
    conn.close()
