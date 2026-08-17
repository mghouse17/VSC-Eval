"""Migration 029 preserves history and closes execution-attempt bypasses."""

from __future__ import annotations

import shutil
import sqlite3
import uuid
from pathlib import Path

import pytest

from tests.factories import make_action, make_policy_set
from voscus.db.execution_service import ExecutionService
from voscus.db.migration_runner import apply_migrations
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db
from voscus.engine.orchestrator import evaluate_action


def _migration_dirs(tmp_path: Path) -> tuple[Path, Path]:
    shipped = Path("src/voscus/db/migrations")
    through_028 = tmp_path / "through-028"
    only_029 = tmp_path / "only-029"
    through_028.mkdir()
    only_029.mkdir()
    for path in sorted(shipped.glob("*.sql")):
        if path.name <= "028_audit_session_run_events.sql":
            shutil.copy2(path, through_028 / path.name)
    shutil.copy2(
        shipped / "029_execution_request_guards.sql",
        only_029 / "029_execution_request_guards.sql",
    )
    return through_028, only_029


def _seed_decision(conn: sqlite3.Connection) -> tuple[str, str]:
    db = DatabaseService(conn)
    action = make_action(id=uuid.uuid4())
    result = evaluate_action(action=action, policy_set=make_policy_set())
    action_id, decision_id, _ = db.persist_evaluation(action, result, "seed")
    return action_id, decision_id


def _insert_execution(
    conn: sqlite3.Connection,
    *,
    action_id: str,
    decision_id: str,
    execution_id: str,
    key: str | None,
    retry_of: str | None = None,
) -> None:
    conn.execute(
        "INSERT INTO executions (execution_id, action_id, decision_id, "
        "executor_type, executor_id, request_id, request_fingerprint, "
        "idempotency_key, retry_of_execution_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            execution_id, action_id, decision_id, "test", "worker", "request",
            f"fingerprint-{execution_id}", key, retry_of,
        ),
    )


def test_migration_preserves_legacy_null_key_and_guards_new_inserts(tmp_path):
    through_028, only_029 = _migration_dirs(tmp_path)
    conn = connect_db(str(tmp_path / "upgrade.db"))
    apply_migrations(conn, through_028)
    action_id, decision_id = _seed_decision(conn)
    legacy_id = str(uuid.uuid4())
    with conn:
        _insert_execution(
            conn, action_id=action_id, decision_id=decision_id,
            execution_id=legacy_id, key=None,
        )

    assert apply_migrations(conn, only_029) == ["029_execution_request_guards"]
    assert ExecutionService(conn).get_execution(legacy_id).idempotency_key is None

    action_id_2, decision_id_2 = _seed_decision(conn)
    with pytest.raises(sqlite3.IntegrityError, match="idempotency_key is required"):
        with conn:
            _insert_execution(
                conn, action_id=action_id_2, decision_id=decision_id_2,
                execution_id=str(uuid.uuid4()), key=None,
            )
    conn.close()


def test_migration_aborts_atomically_on_duplicate_root_attempts(tmp_path):
    through_028, only_029 = _migration_dirs(tmp_path)
    conn = connect_db(str(tmp_path / "unsafe.db"))
    apply_migrations(conn, through_028)
    action_id, decision_id = _seed_decision(conn)
    with conn:
        _insert_execution(
            conn, action_id=action_id, decision_id=decision_id,
            execution_id=str(uuid.uuid4()), key="root-one",
        )
        _insert_execution(
            conn, action_id=action_id, decision_id=decision_id,
            execution_id=str(uuid.uuid4()), key="root-two",
        )

    with pytest.raises(sqlite3.IntegrityError, match="safe = 1"):
        apply_migrations(conn, only_029)

    assert conn.execute(
        "SELECT COUNT(*) FROM schema_migrations WHERE version = ?",
        ("029_execution_request_guards",),
    ).fetchone()[0] == 0
    assert conn.execute(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' "
        "AND name = 'executions_require_idempotency_key'"
    ).fetchone()[0] == 0
    conn.close()
