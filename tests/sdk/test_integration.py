"""Live end-to-end SDK tests against a REAL local HTTP server.

This is the only SDK suite that opens a real socket: it starts the actual Flask
app with ``werkzeug.serving.make_server`` on an ephemeral ``127.0.0.1`` port in a
background thread, and drives it with a real :class:`VoscusClient` over HTTP.

Scope is deliberately limited (per the locked plan) to the two live endpoints —
``POST /decisions`` and ``POST /evaluate`` — plus an auth-failure path. The
approvals/executions resources have no server route yet and are covered by the
mock-based unit suite.

Thread affinity: ``create_app`` (which opens the single SQLite connection) is
called **inside the server thread**, and the server runs single-threaded, so the
connection is only ever used by the thread that created it.
"""

from __future__ import annotations

# Pytest fixtures are passed to tests as same-named parameters — this is the
# standard pattern, not a genuine shadowing bug.
# pylint: disable=redefined-outer-name

import threading

import pytest
from werkzeug.serving import make_server

from tests.factories import make_action_dict
from tests.project_provisioning import provision_for_app
from voscus.app import create_app
from voscus.config import Config
from voscus_sdk import RunStatus, SessionStatus, VoscusClient
from voscus_sdk.exceptions import VoscusAuthenticationError
from voscus_sdk.models.decisions import DecisionOutcome
from voscus_sdk.models.executions import ExecutionCreateRequest, ExecutionStatus

pytestmark = pytest.mark.integration

AGENT_KEY = "e2e-agent-key"
AGENT_ID = "e2e-agent"


@pytest.fixture
def live_base_url(tmp_path):
    """Start the real app on an ephemeral port; yield its base URL."""
    db_path = tmp_path / "e2e.db"

    class E2EConfig(Config):
        """Flask config for the live E2E server (tmp DB, test agent key)."""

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
            # create_app opens the SQLite connection HERE, in this thread.
            app = create_app(E2EConfig)
            # Provision on the same connection, for the same reason.
            provision_for_app(app, project_key="e2e-project", agent_ids=(AGENT_ID,))
            server = make_server("127.0.0.1", 0, app, threaded=False)
            holder["server"] = server
            holder["port"] = server.server_port
            ready.set()
            server.serve_forever()
        except BaseException as exc:  # pylint: disable=broad-exception-caught
            # Surface any server-startup error to the waiting test thread.
            failure["exc"] = exc
            ready.set()

    thread = threading.Thread(target=_serve, name="voscus-e2e-server", daemon=True)
    thread.start()
    if not ready.wait(timeout=15):
        raise RuntimeError("live server did not start in time")
    if "exc" in failure:
        raise failure["exc"]

    yield f"http://127.0.0.1:{holder['port']}"

    server = holder.get("server")
    if server is not None:
        server.shutdown()  # type: ignore[attr-defined]
    thread.join(timeout=5)


def _client(base_url: str, *, api_key: str = AGENT_KEY) -> VoscusClient:
    return VoscusClient(api_key=api_key, base_url=base_url, max_retries=0)


def test_session_run_lifecycle_end_to_end_over_real_http(live_base_url):
    with _client(live_base_url) as client:
        session = client.start_session(
            agent_name="codex", metadata={"repo": "voscus"},
            idempotency_key="e2e-session", project_id="e2e-project",
        )
        replay = client.start_session(
            agent_name="codex", metadata={"repo": "voscus"},
            idempotency_key="e2e-session", project_id="e2e-project",
        )
        run = client.start_run(
            session=session, objective="remediate", idempotency_key="e2e-run",
            project_id="e2e-project",
        )
        decision = client.request_decision(
            make_action_dict(agent_id=AGENT_ID), session_id=session.session_id,
            run_id=run.run_id, idempotency_key="e2e-linked-decision",
            project_id="e2e-project",
        )
        done = client.complete_run(
            run, status=RunStatus.SUCCEEDED, summary="done",
            idempotency_key="e2e-run-complete", project_id="e2e-project",
        )
        ended = client.complete_session(
            session, status=SessionStatus.COMPLETED,
            idempotency_key="e2e-session-complete", project_id="e2e-project",
        )
        fetched_run = client.runs.get(run.run_id, project_id="e2e-project")

    assert replay.session_id == session.session_id
    assert decision.request_id
    assert done.status is RunStatus.SUCCEEDED and fetched_run.summary == "done"
    assert ended.status is SessionStatus.COMPLETED


def test_evaluate_bearer_auth_end_to_end(live_base_url):
    action = make_action_dict(agent_id=AGENT_ID)
    with _client(live_base_url) as client:
        result = client.decisions.evaluate(action)
    assert isinstance(result.decision, DecisionOutcome)
    assert result.facts_source == "unverified_input"
    assert result.policy_version == "evaluate-endpoint-test-1"
    assert result.request_id  # server echoed a request id


def test_create_persists_and_echoes_request_id(live_base_url):
    action = make_action_dict(agent_id=AGENT_ID)
    with _client(live_base_url) as client:
        result = client.decisions.create(
            action, idempotency_key="e2e-create-decision"
        )
    assert isinstance(result.decision, DecisionOutcome)
    assert result.request_id
    # The Bearer header the SDK sent authenticated end-to-end (200, not 401/403).
    assert result.meta.status_code == 200


def test_create_returns_persisted_ids_over_http(live_base_url):
    """POST /decisions returns the server-assigned action_id/decision_id, enabling
    the decision -> execution handoff without any out-of-band lookup."""
    action = make_action_dict(agent_id=AGENT_ID)
    with _client(live_base_url) as client:
        result = client.decisions.create(
            action, idempotency_key="e2e-decision-handoff"
        )
        # Both ids are present and usable to create an execution.
        assert result.action_id
        assert result.decision_id
        execution = client.executions.create(
            result.action_id,
            ExecutionCreateRequest(
                executor_type="claude_code", executor_id="e2e-tool",
                decision_id=result.decision_id,
            ),
            idempotency_key="e2e-execution-handoff",
        )
    assert execution.action_id == result.action_id
    assert execution.decision_id == result.decision_id
    assert execution.status is ExecutionStatus.PENDING


def test_evaluate_omits_persisted_ids(live_base_url):
    """POST /evaluate is preview-only (no persistence), so it exposes no ids."""
    action = make_action_dict(agent_id=AGENT_ID)
    with _client(live_base_url) as client:
        result = client.decisions.evaluate(action)
    assert result.action_id is None
    assert result.decision_id is None


def test_bad_api_key_raises_authentication_error(live_base_url):
    action = make_action_dict(agent_id=AGENT_ID)
    with _client(live_base_url, api_key="wrong-key") as client:
        with pytest.raises(VoscusAuthenticationError) as excinfo:
            client.decisions.evaluate(action)
    assert excinfo.value.status_code == 403
    assert excinfo.value.code == "invalid_api_key"


def test_agent_id_mismatch_raises_authentication_error(live_base_url):
    action = make_action_dict(agent_id="someone-else")
    with _client(live_base_url) as client:
        with pytest.raises(VoscusAuthenticationError) as excinfo:
            client.decisions.evaluate(action)
    assert excinfo.value.status_code == 403
    assert excinfo.value.code == "agent_id_mismatch"
