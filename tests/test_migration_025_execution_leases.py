"""Migration 025 preserves executions while adding durable ownership fields."""

from __future__ import annotations

import shutil
import uuid
from pathlib import Path

from tests.factories import make_action, make_policy_set
from voscus.db.execution_service import ExecutionService
from voscus.db.migration_runner import apply_migrations
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db
from voscus.engine.orchestrator import evaluate_action


def test_migration_025_preserves_execution_and_adds_lease_columns(tmp_path):
    shipped = Path("src/voscus/db/migrations")
    through_024 = tmp_path / "through-024"
    only_025 = tmp_path / "only-025"
    through_024.mkdir()
    only_025.mkdir()
    for path in sorted(shipped.glob("*.sql")):
        if path.name <= "024_github_gateway_scope.sql":
            shutil.copy2(path, through_024 / path.name)
    shutil.copy2(
        shipped / "025_execution_leases.sql",
        only_025 / "025_execution_leases.sql",
    )
    conn = connect_db(str(tmp_path / "execution-upgrade.db"))
    apply_migrations(conn, through_024)
    db = DatabaseService(conn)
    action = make_action(id=uuid.uuid4())
    evaluation = evaluate_action(action=action, policy_set=make_policy_set())
    action_id, decision_id, _ = db.persist_evaluation(action, evaluation, "seed")
    execution = ExecutionService(conn).create_execution(
        action_id=action_id, decision_id=decision_id,
        executor_type="test", executor_id="worker", request_id="exec-seed",
        idempotency_key="idem-migration-025",
    )

    assert apply_migrations(conn, only_025) == ["025_execution_leases"]
    row = conn.execute(
        "SELECT execution_id, status, lease_owner, lease_expires_at, heartbeat_at, "
        "fencing_token, execution_deadline_at FROM executions"
    ).fetchone()
    assert tuple(row) == (
        execution.execution_id, "pending", None, None, None, 0, None
    )
    columns = {item[1] for item in conn.execute("PRAGMA table_info(executions)")}
    assert {
        "lease_owner", "lease_expires_at", "heartbeat_at",
        "fencing_token", "execution_deadline_at",
    } <= columns
    conn.close()
