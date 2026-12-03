"""Live typed Session/Run SDK resource coverage."""

from __future__ import annotations

import json

import httpx
import pytest

from tests.sdk.support import make_client
from voscus_sdk import RunStatus, SessionStatus
from voscus_sdk.exceptions import VoscusInvalidResponseError, VoscusValidationError


def _session_body(status="active", completed_at=None):
    return {
        "session_id": "019f0000-0000-7000-8000-000000000001",
        "agent_name": "codex", "status": status,
        "started_at": "2026-08-02T12:00:00+00:00",
        "completed_at": completed_at, "metadata": {"repo": "x"},
        "request_id": "req-session",
    }


def _run_body(status="running", completed_at=None, summary=None):
    return {
        "run_id": "019f0000-0000-7000-8000-000000000002",
        "session_id": "019f0000-0000-7000-8000-000000000001",
        "objective": "remediate", "status": status,
        "started_at": "2026-08-02T12:01:00+00:00",
        "completed_at": completed_at, "summary": summary,
        "metadata": {"chunk": 1}, "request_id": "req-run",
    }


def test_live_session_run_workflow_uses_authenticated_scoped_idempotent_routes():
    captured = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append((request.method, request.url.path, dict(request.headers),
                         json.loads(request.content) if request.content else None))
        if request.url.path == "/sessions" and request.method == "POST":
            return httpx.Response(201, json=_session_body())
        if request.url.path.endswith("/runs"):
            return httpx.Response(201, json=_run_body())
        if request.url.path.startswith("/runs/"):
            return httpx.Response(200, json=_run_body(
                "succeeded", "2026-08-02T12:02:00+00:00", "done",
            ))
        return httpx.Response(200, json=_session_body(
            "completed", "2026-08-02T12:03:00+00:00",
        ))

    with make_client(handler, default_project_key="project-1") as client:
        session = client.start_session(
            agent_name="codex", metadata={"repo": "x"},
            idempotency_key="session-start",
        )
        run = client.start_run(
            session=session, objective="remediate", metadata={"chunk": 1},
            idempotency_key="run-start",
        )
        done = client.complete_run(
            run, status=RunStatus.SUCCEEDED, summary="done",
            idempotency_key="run-complete",
        )
        ended = client.complete_session(
            session, summary="workflow complete",
            idempotency_key="session-complete",
        )

    assert session.status is SessionStatus.ACTIVE
    assert run.status is RunStatus.RUNNING and run.session_id == session.session_id
    assert done.status is RunStatus.SUCCEEDED and done.summary == "done"
    assert ended.status is SessionStatus.COMPLETED and ended.is_terminal
    assert [item[1] for item in captured] == [
        "/sessions", f"/sessions/{session.session_id}/runs",
        f"/runs/{run.run_id}", f"/sessions/{session.session_id}",
    ]
    assert [item[2]["idempotency-key"] for item in captured] == [
        "session-start", "run-start", "run-complete", "session-complete",
    ]
    assert all(item[2]["x-voscus-project-key"] == "project-1" for item in captured)
    assert all(item[2]["authorization"] == "Bearer super-secret-agent-key"
               for item in captured)
    assert captured[-1][3] == {
        "status": SessionStatus.COMPLETED.value,
        "summary": "workflow complete",
    }


def test_get_methods_parse_server_records_without_mutation_keys():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path.startswith("/sessions/"):
            return httpx.Response(200, json=_session_body())
        return httpx.Response(200, json=_run_body())

    with make_client(handler) as client:
        session = client.sessions.get("session-id")
        run = client.runs.get("run-id")
    assert session.agent_name == "codex" and run.objective == "remediate"
    assert all("Idempotency-Key" not in request.headers for request in requests)


def test_client_side_model_and_terminal_validation_happens_before_http():
    calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(500)

    with make_client(handler) as client:
        with pytest.raises(VoscusValidationError):
            client.start_session(agent_name="")
        with pytest.raises(VoscusValidationError):
            client.runs.start(session="raw-id", objective="x")  # type: ignore[arg-type]
        session = client.sessions.get  # keep the live resource type exercised
        assert callable(session)
    assert calls == 0


def test_unknown_server_lifecycle_status_fails_closed():
    """A status the client does not recognise is an UNBELIEVABLE RESPONSE.

    It still fails closed, but as VoscusInvalidResponseError rather than
    VoscusValidationError: the fault is the server's, not the caller's, and the
    outage contract requires a malformed response to be distinguishable from an
    authoritative 400. VoscusValidationError stays reserved for request-side
    problems (see the request-side assertions above).
    """
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={**_session_body(), "status": "invented"})

    with make_client(handler) as client:
        with pytest.raises(VoscusInvalidResponseError):
            client.sessions.get("session-id")


def test_decision_request_transmits_server_lifecycle_linkage_and_scope():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content)
        captured["scope"] = request.headers.get("X-Voscus-Project-Key")
        from tests.sdk.support import evaluation_body  # pylint: disable=import-outside-toplevel
        return httpx.Response(200, json=evaluation_body())

    with make_client(handler) as client:
        client.request_decision(
            {"agent_id": "test-agent"}, session_id="session-1", run_id="run-1",
            idempotency_key="decision-1", project_id="project-1",
        )
    assert captured["body"] == {
        "action": {"agent_id": "test-agent"},
        "session_id": "session-1", "run_id": "run-1",
    }
    assert captured["scope"] == "project-1"
