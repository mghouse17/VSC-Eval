"""Automatic execution and outer-ledger renewal during connector dispatch."""

from __future__ import annotations

import time

import pytest

from tests.agent_runtime_support import CONTEXT, fs_connector, new_conn, resolving_waiter
from voscus.agent_runtime import AgentRuntime
from voscus.db.errors import ExecutionLeaseFencedError
from voscus.db.execution_service import ExecutionService
from voscus.db.service import DatabaseService
from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation
from voscus.retry_policy import retry_policy_from_config


class _SlowConnector:
    def __init__(self, inner, *, fence: bool = False) -> None:
        self._inner = inner
        self.name = inner.name
        self.fence = fence
        self.before = None
        self.after = None

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def execute(self, request, capability, actor, conn):
        self.before = _heartbeat_state(conn)
        if self.fence:
            with conn:
                conn.execute(
                    "UPDATE executions SET fencing_token = fencing_token + 1 "
                    "WHERE status = 'executing'"
                )
        time.sleep(1.2)
        self.after = _heartbeat_state(conn)
        return self._inner.execute(request, capability, actor, conn)


def _heartbeat_state(conn):
    execution = conn.execute(
        "SELECT heartbeat_at FROM executions ORDER BY created_at DESC LIMIT 1"
    ).fetchone()
    ledger = conn.execute(
        "SELECT heartbeat_at FROM operation_ledger ORDER BY created_at DESC LIMIT 1"
    ).fetchone()
    return (execution[0] if execution else None, ledger[0] if ledger else None)


def _request():
    return FilesystemActionRequest(
        operation=FilesystemOperation.WRITE, path="a.txt", content="after",
        overwrite=True,
    )


def test_file_backed_runtime_renews_execution_and_outer_ledger_while_connector_runs(tmp_path):
    (tmp_path / "a.txt").write_text("before", encoding="utf-8")
    conn = new_conn(tmp_path)
    connector = _SlowConnector(fs_connector(tmp_path))
    db = DatabaseService(conn)
    runtime = AgentRuntime(
        db, ExecutionService(conn), waiter=resolving_waiter(conn, db, outcome="approved"),
        heartbeat_interval_seconds=0.15, heartbeat_lease_seconds=1,
        retry_policy=retry_policy_from_config(),
    )

    result = runtime.execute(
        connector, _request(), CONTEXT, operation_key="automatic-heartbeat",
    )

    assert result.execution_status.value == "succeeded"
    assert connector.before is not None and connector.after is not None
    assert connector.after[0] != connector.before[0]
    assert connector.after[1] != connector.before[1]
    conn.close()


def test_lost_fencing_during_dispatch_quarantines_outcome_instead_of_finalizing(tmp_path):
    (tmp_path / "a.txt").write_text("before", encoding="utf-8")
    conn = new_conn(tmp_path)
    connector = _SlowConnector(fs_connector(tmp_path), fence=True)
    db = DatabaseService(conn)
    runtime = AgentRuntime(
        db, ExecutionService(conn), waiter=resolving_waiter(conn, db, outcome="approved"),
        heartbeat_interval_seconds=0.15, heartbeat_lease_seconds=1,
        retry_policy=retry_policy_from_config(),
    )

    with pytest.raises(ExecutionLeaseFencedError):
        runtime.execute(
            connector, _request(), CONTEXT, operation_key="fenced-heartbeat",
        )

    row = conn.execute("SELECT status FROM executions").fetchone()
    ledger = conn.execute("SELECT status FROM operation_ledger").fetchone()
    assert row[0] == "unknown" and ledger[0] == "unknown"
    conn.close()
