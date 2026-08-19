"""Persistence + idempotency-flag tests for execution records.

File-backed SQLite so we can prove executions survive a fresh connection, and
that create_execution_checked() reports replay correctly.
"""

from __future__ import annotations

import sqlite3
import uuid

import pytest

import voscus.db.execution_service as service_mod
from tests.factories import make_action, make_policy_set
from voscus.db.errors import IdempotencyConflictError
from voscus.db.execution_service import ExecutionCreationResult, ExecutionService
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db, initialize_db
from voscus.domain_model.enums import ExecutionStatus
from voscus.domain_model.execution import Execution
from voscus.engine.orchestrator import evaluate_action


def _open(db_path):
    conn = connect_db(str(db_path))
    initialize_db(conn)
    return conn


def _seed_allow(conn: sqlite3.Connection) -> tuple[str, str]:
    db = DatabaseService(conn)
    action = make_action(id=uuid.uuid4())
    result = evaluate_action(action=action, policy_set=make_policy_set())
    action_id, decision_id, _esc = db.persist_evaluation(
        action=action, evaluation=result, request_id="seed"
    )
    return action_id, decision_id


def test_migration_008_applied_on_fresh_initialize(tmp_path):
    conn = _open(tmp_path / "m.db")
    tables = {
        row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }
    indexes = {
        row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index'"
        ).fetchall()
    }
    assert "executions" in tables
    assert "idx_executions_status" in indexes
    assert "idx_executions_project_idempotency_key" in indexes
    versions = {row[0] for row in conn.execute("SELECT version FROM schema_migrations").fetchall()}
    assert "008_executions" in versions
    conn.close()


def test_create_persists_across_new_connection(tmp_path):
    db_path = tmp_path / "p.db"
    conn = _open(db_path)
    action_id, decision_id = _seed_allow(conn)
    svc = ExecutionService(conn)
    execution = svc.create_execution(
        action_id=action_id, decision_id=decision_id,
        executor_type="claude_code", executor_id="tool-1", request_id="r1",
        idempotency_key="idem-persist-record",
        metadata={"k": "v"},
    )
    conn.close()

    conn2 = connect_db(str(db_path))
    loaded = ExecutionService(conn2).get_execution(execution.execution_id)
    assert loaded is not None
    assert loaded.status is ExecutionStatus.PENDING
    assert loaded.action_id == action_id
    assert dict(loaded.metadata) == {"k": "v"}
    conn2.close()


def test_all_transitions_persist_with_timestamps(tmp_path):
    db_path = tmp_path / "t.db"
    conn = _open(db_path)
    action_id, decision_id = _seed_allow(conn)
    svc = ExecutionService(conn)
    execution = svc.create_execution(
        action_id=action_id, decision_id=decision_id,
        executor_type="claude_code", executor_id="tool-1", request_id="r1",
        idempotency_key="idem-persist-outcome",
    )
    eid = execution.execution_id
    svc.authorize_execution(eid)
    svc.start_execution(eid)
    svc.complete_execution(eid, result_summary="ok", result_reference="commit:x",
                           observed_effects={"o": 1})
    conn.close()

    loaded = ExecutionService(connect_db(str(db_path))).get_execution(eid)
    assert loaded.status is ExecutionStatus.SUCCEEDED
    assert loaded.authorized_at is not None
    assert loaded.started_at is not None
    assert loaded.completed_at is not None
    assert loaded.result_summary == "ok"
    assert loaded.result_reference == "commit:x"
    assert dict(loaded.observed_effects) == {"o": 1}


def test_retry_lineage_persists(tmp_path):
    db_path = tmp_path / "retry.db"
    conn = _open(db_path)
    action_id, decision_id = _seed_allow(conn)
    svc = ExecutionService(conn)
    original = svc.create_execution(
        action_id=action_id, decision_id=decision_id,
        executor_type="claude_code", executor_id="tool-1", request_id="r1",
        idempotency_key="idem-persist-retry-root",
    )
    svc.authorize_execution(original.execution_id)
    svc.start_execution(original.execution_id)
    svc.fail_execution(original.execution_id, failure_code="tool_error")
    retry = svc.create_retry(
        original.execution_id, request_id="r-retry",
        idempotency_key="idem-persist-retry-child",
    )
    conn.close()

    loaded = ExecutionService(connect_db(str(db_path))).get_execution(retry.execution_id)
    assert loaded.retry_of_execution_id == original.execution_id
    assert loaded.attempt_number == 2
    assert loaded.request_fingerprint  # persisted, server-computed


def test_create_execution_checked_reports_replay(tmp_path):
    conn = _open(tmp_path / "idem.db")
    action_id, decision_id = _seed_allow(conn)
    svc = ExecutionService(conn)
    key = f"idem-{uuid.uuid4()}"

    first = svc.create_execution_checked(
        action_id=action_id, decision_id=decision_id,
        executor_type="claude_code", executor_id="tool-1", request_id="r1",
        idempotency_key=key,
    )
    assert isinstance(first, ExecutionCreationResult)
    assert first.replayed is False

    replay = svc.create_execution_checked(
        action_id=action_id, decision_id=decision_id,
        executor_type="claude_code", executor_id="tool-1", request_id="r2",
        idempotency_key=key,
    )
    assert replay.replayed is True
    assert replay.execution.execution_id == first.execution.execution_id
    conn.close()


def test_create_execution_checked_conflict_on_different_fingerprint(tmp_path):
    conn = _open(tmp_path / "conflict.db")
    action_id, decision_id = _seed_allow(conn)
    svc = ExecutionService(conn)
    key = f"idem-{uuid.uuid4()}"
    svc.create_execution_checked(
        action_id=action_id, decision_id=decision_id,
        executor_type="claude_code", executor_id="tool-1", request_id="r1",
        idempotency_key=key,
    )
    with pytest.raises(IdempotencyConflictError):
        svc.create_execution_checked(
            action_id=action_id, decision_id=decision_id,
            executor_type="claude_code", executor_id="tool-2", request_id="r2",
            idempotency_key=key,
        )
    conn.close()


def test_create_execution_return_type_unchanged(tmp_path):
    conn = _open(tmp_path / "type.db")
    action_id, decision_id = _seed_allow(conn)
    svc = ExecutionService(conn)
    result = svc.create_execution(
        action_id=action_id, decision_id=decision_id,
        executor_type="claude_code", executor_id="tool-1", request_id="r1",
        idempotency_key="idem-return-type",
    )
    assert isinstance(result, Execution)
    conn.close()


def test_failed_audit_write_rolls_back_creation(tmp_path, monkeypatch):
    conn = _open(tmp_path / "rollback.db")
    action_id, decision_id = _seed_allow(conn)
    svc = ExecutionService(conn)

    def _boom(*_a, **_k):
        raise RuntimeError("audit write failed")

    monkeypatch.setattr(service_mod, "append_audit_event", _boom)
    with pytest.raises(RuntimeError):
        svc.create_execution(
            action_id=action_id, decision_id=decision_id,
            executor_type="claude_code", executor_id="tool-1", request_id="r1",
            idempotency_key="idem-audit-rollback",
        )
    monkeypatch.undo()

    # No execution row survived the rolled-back transaction.
    count = conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0]
    assert count == 0
    conn.close()


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__, "-q"])
