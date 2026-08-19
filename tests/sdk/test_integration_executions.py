"""Live end-to-end SDK tests for the execution routes against a REAL server.

Starts the actual Flask app on an ephemeral port (create_app INSIDE the server
thread for SQLite connection affinity) and drives it with a real VoscusClient.
The action+decision an execution needs are seeded directly into the server's
file-backed DB from the test thread (the /decisions response does not expose the
persisted ids), relying on SQLite cross-connection visibility of committed rows.
"""

from __future__ import annotations

import threading
import uuid

import pytest
from werkzeug.serving import make_server

from tests.factories import make_action, make_policy_set
from voscus.app import create_app
from voscus.config import Config
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db
from voscus.engine.orchestrator import evaluate_action
from voscus_sdk import VoscusClient
from voscus_sdk.exceptions import (
    VoscusConflictError,
    VoscusExecutionLeaseError,
    VoscusExecutionTransitionError,
    VoscusIdempotencyConflictError,
    VoscusNotFoundError,
)
from voscus_sdk.models.executions import ExecutionCreateRequest, ExecutionStatus

# pylint: disable=redefined-outer-name

pytestmark = pytest.mark.integration

AGENT_KEY = "e2e-exec-key"
AGENT_ID = "e2e-exec-agent"


@pytest.fixture
def live_server(tmp_path):
    """Start the real app on an ephemeral port; yield (base_url, db_path)."""
    db_path = tmp_path / "e2e_exec.db"

    class E2EConfig(Config):
        """Flask config for the live execution E2E server (tmp DB, test agent key)."""

        TESTING = True
        VOSCUS_AGENT_KEYS = {AGENT_KEY: AGENT_ID}
        VOSCUS_ADMIN_KEY = "admin-secret"
        VOSCUS_POLICY_PATH = "tests/fixtures/policies/evaluate_endpoint.yaml"
        VOSCUS_DB_PATH = str(db_path)
        MAX_CONTENT_LENGTH = 1_048_576

    holder: dict[str, object] = {}
    ready = threading.Event()
    failure: dict[str, BaseException] = {}

    def _serve() -> None:
        try:
            app = create_app(E2EConfig)
            server = make_server("127.0.0.1", 0, app, threaded=False)
            holder["server"] = server
            holder["port"] = server.server_port
            ready.set()
            server.serve_forever()
        except BaseException as exc:  # pylint: disable=broad-exception-caught
            failure["exc"] = exc
            ready.set()

    thread = threading.Thread(target=_serve, name="voscus-e2e-exec", daemon=True)
    thread.start()
    if not ready.wait(timeout=15):
        raise RuntimeError("live server did not start in time")
    if "exc" in failure:
        raise failure["exc"]

    yield f"http://127.0.0.1:{holder['port']}", db_path

    server = holder.get("server")
    if server is not None:
        server.shutdown()  # type: ignore[attr-defined]
    thread.join(timeout=5)


def _seed(db_path) -> tuple[str, str]:
    """Persist an ALLOW action+decision via a separate connection to the file DB."""
    conn = connect_db(str(db_path))
    conn.execute("PRAGMA busy_timeout = 10000")
    db = DatabaseService(conn)
    action = make_action(id=uuid.uuid4(), agent_id=AGENT_ID)
    result = evaluate_action(action=action, policy_set=make_policy_set())
    action_id, decision_id, _esc = db.persist_evaluation(
        action=action, evaluation=result, request_id="seed"
    )
    conn.close()
    return action_id, decision_id


def _client(base_url: str) -> VoscusClient:
    return VoscusClient(api_key=AGENT_KEY, base_url=base_url, max_retries=0)


def _create_request(decision_id: str) -> ExecutionCreateRequest:
    return ExecutionCreateRequest(
        executor_type="claude_code", executor_id="tool-1", decision_id=decision_id
    )


def test_create_and_get_roundtrip(live_server):
    base_url, db_path = live_server
    action_id, decision_id = _seed(db_path)
    with _client(base_url) as client:
        created = client.executions.create(
            action_id, _create_request(decision_id),
            idempotency_key="idem-create-get",
        )
        assert created.status is ExecutionStatus.PENDING
        fetched = client.executions.get(created.execution_id)
    assert fetched.execution_id == created.execution_id
    assert fetched.status is ExecutionStatus.PENDING


def test_report_started_reaches_executing(live_server):
    base_url, db_path = live_server
    action_id, decision_id = _seed(db_path)
    with _client(base_url) as client:
        execution = client.report_execution_started(
            action_id=action_id, decision_id=decision_id,
            executor_type="claude_code", executor_id="tool-1",
            idempotency_key="idem-report-started",
        )
    assert execution.status is ExecutionStatus.EXECUTING
    assert execution.started_at is not None


def test_report_result_succeeded(live_server):
    base_url, db_path = live_server
    action_id, decision_id = _seed(db_path)
    with _client(base_url) as client:
        execution = client.report_execution_started(
            action_id=action_id, decision_id=decision_id,
            executor_type="claude_code", executor_id="tool-1",
            idempotency_key="idem-report-success",
        )
        final = client.report_execution_result(
            execution.execution_id, status=ExecutionStatus.SUCCEEDED,
            lease=execution.lease,
            result_summary="completed", result_reference="commit:abc",
        )
    assert final.status is ExecutionStatus.SUCCEEDED
    assert final.result_summary == "completed"


def test_report_result_failed(live_server):
    base_url, db_path = live_server
    action_id, decision_id = _seed(db_path)
    with _client(base_url) as client:
        execution = client.report_execution_started(
            action_id=action_id, decision_id=decision_id,
            executor_type="claude_code", executor_id="tool-1",
            idempotency_key="idem-report-failure",
        )
        final = client.report_execution_result(
            execution.execution_id, status=ExecutionStatus.FAILED,
            lease=execution.lease, failure_code="tool_error",
        )
    assert final.status is ExecutionStatus.FAILED
    assert final.failure_code == "tool_error"


def test_terminal_transition_conflict(live_server):
    base_url, db_path = live_server
    action_id, decision_id = _seed(db_path)
    with _client(base_url) as client:
        execution = client.report_execution_started(
            action_id=action_id, decision_id=decision_id,
            executor_type="claude_code", executor_id="tool-1",
            idempotency_key="idem-terminal-conflict",
        )
        client.report_execution_result(
            execution.execution_id, status=ExecutionStatus.SUCCEEDED,
            lease=execution.lease,
        )
        with pytest.raises(VoscusExecutionLeaseError):
            client.report_execution_result(
                execution.execution_id, status=ExecutionStatus.SUCCEEDED,
                lease=execution.lease,
            )


def test_idempotent_create_replay(live_server):
    base_url, db_path = live_server
    action_id, decision_id = _seed(db_path)
    key = f"idem-{uuid.uuid4()}"
    with _client(base_url) as client:
        first = client.executions.create(
            action_id, _create_request(decision_id), idempotency_key=key
        )
        replay = client.executions.create(
            action_id, _create_request(decision_id), idempotency_key=key
        )
    assert replay.execution_id == first.execution_id


def test_idempotency_conflict(live_server):
    base_url, db_path = live_server
    action_id, decision_id = _seed(db_path)
    key = f"idem-{uuid.uuid4()}"
    with _client(base_url) as client:
        client.executions.create(
            action_id,
            ExecutionCreateRequest(
                executor_type="claude_code", executor_id="tool-1", decision_id=decision_id
            ),
            idempotency_key=key,
        )
        with pytest.raises(VoscusIdempotencyConflictError):
            client.executions.create(
                action_id,
                ExecutionCreateRequest(
                    executor_type="claude_code", executor_id="tool-2", decision_id=decision_id
                ),
                idempotency_key=key,
            )


def test_get_unknown_execution_raises_not_found(live_server):
    base_url, _db_path = live_server
    with _client(base_url) as client:
        with pytest.raises(VoscusNotFoundError):
            client.executions.get(str(uuid.uuid4()))


def test_repeat_transition_surfaces_conflict(live_server):
    """A transition that is no longer valid from the current state surfaces a
    409 conflict (invalid_execution_transition) — the live counterpart of a
    lost-response PATCH retry. (Deterministic CAS/stale coverage lives in the
    service + route unit tests, where a real two-connection race can be forced.)
    """
    base_url, db_path = live_server
    action_id, decision_id = _seed(db_path)
    with _client(base_url) as client:
        execution = client.executions.create(
            action_id, _create_request(decision_id),
            idempotency_key="idem-repeat-transition",
        )
        client.executions.authorize(execution.execution_id)
        with pytest.raises((VoscusConflictError, VoscusExecutionTransitionError)):
            client.executions.authorize(execution.execution_id)


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__, "-q", "-m", "integration"])
