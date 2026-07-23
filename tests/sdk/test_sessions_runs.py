"""Local-only Session/Run lifecycle: field preservation, terminal immutability, no HTTP."""

from __future__ import annotations

from datetime import UTC, datetime

import httpx
import pytest

from tests.sdk.support import make_client
from voscus_sdk import Run, RunStatus, Session, SessionStatus
from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.resources.runs import RunsResource
from voscus_sdk.resources.sessions import SessionsResource


def _boom_handler(_request: httpx.Request) -> httpx.Response:
    raise AssertionError("local sessions/runs must never perform HTTP")


# ---------------------------------------------------------------------------
# No HTTP is ever performed by the local resources
# ---------------------------------------------------------------------------


def test_sessions_and_runs_never_perform_http():
    # The client's transport raises on any request; local calls must not touch it.
    with make_client(_boom_handler) as client:
        session = client.start_session(agent_name="claude-code", metadata={"repo": "x"})
        run = client.start_run(session=session, objective="do a thing")
        client.complete_run(run, status=RunStatus.SUCCEEDED, summary="ok")
        client.complete_session(session, status=SessionStatus.ENDED)


# ---------------------------------------------------------------------------
# Construction & id shape
# ---------------------------------------------------------------------------


def test_start_session_id_shape_and_status():
    session = SessionsResource().start(agent_name="agent-x")
    assert session.session_id.startswith("sess_")
    assert session.status is SessionStatus.ACTIVE
    assert session.completed_at is None


def test_start_run_accepts_session_model_and_stores_parent_id():
    session = SessionsResource().start(agent_name="agent-x")
    run = RunsResource().start(session=session, objective="update config")
    assert run.run_id.startswith("run_")
    assert run.session_id == session.session_id
    assert run.status is RunStatus.RUNNING


def test_start_run_rejects_raw_session_id():
    with pytest.raises(VoscusValidationError):
        RunsResource().start(session="sess_123", objective="x")  # type: ignore[arg-type]


def test_metadata_is_copied_not_aliased():
    original = {"k": "v"}
    session = SessionsResource().start(agent_name="a", metadata=original)
    original["k"] = "mutated"
    assert session.metadata == {"k": "v"}  # snapshot, not aliased


# ---------------------------------------------------------------------------
# Completion: model-only, field-preserving
# ---------------------------------------------------------------------------


def test_complete_rejects_non_model_input():
    with pytest.raises(VoscusValidationError):
        SessionsResource().complete("sess_1")  # type: ignore[arg-type]
    with pytest.raises(VoscusValidationError):
        RunsResource().complete("run_1", status=RunStatus.SUCCEEDED)  # type: ignore[arg-type]


def test_session_completion_preserves_all_fields():
    res = SessionsResource()
    session = res.start(agent_name="agent-x", metadata={"a": 1})
    ended = res.complete(session, status=SessionStatus.ENDED)
    assert ended.session_id == session.session_id
    assert ended.agent_name == session.agent_name
    assert ended.started_at == session.started_at
    assert dict(ended.metadata) == {"a": 1}
    assert ended.status is SessionStatus.ENDED
    assert ended.completed_at is not None


def test_run_completion_preserves_all_fields():
    session = SessionsResource().start(agent_name="agent-x")
    res = RunsResource()
    run = res.start(session=session, objective="obj", metadata={"b": 2})
    done = res.complete(run, status=RunStatus.SUCCEEDED, summary="done")
    assert done.run_id == run.run_id
    assert done.session_id == run.session_id
    assert done.objective == "obj"
    assert done.started_at == run.started_at
    assert dict(done.metadata) == {"b": 2}
    assert done.status is RunStatus.SUCCEEDED
    assert done.summary == "done"


def test_completion_requires_terminal_status():
    session = SessionsResource().start(agent_name="a")
    with pytest.raises(VoscusValidationError):
        SessionsResource().complete(session, status=SessionStatus.ACTIVE)
    run_session = SessionsResource().start(agent_name="a")
    run = RunsResource().start(session=run_session, objective="o")
    with pytest.raises(VoscusValidationError):
        RunsResource().complete(run, status=RunStatus.RUNNING)


# ---------------------------------------------------------------------------
# Terminal-state immutability (round-3 #1)
# ---------------------------------------------------------------------------


def test_session_same_status_completion_returns_same_object():
    res = SessionsResource()
    ended = res.complete(res.start(agent_name="a"), status=SessionStatus.ENDED)
    assert res.complete(ended, status=SessionStatus.ENDED) is ended


def test_run_same_status_completion_returns_same_object():
    session = SessionsResource().start(agent_name="a")
    res = RunsResource()
    done = res.complete(
        res.start(session=session, objective="o"), status=RunStatus.SUCCEEDED, summary="s"
    )
    assert res.complete(done, status=RunStatus.SUCCEEDED) is done


def test_session_different_terminal_status_raises():
    res = SessionsResource()
    ended = res.complete(res.start(agent_name="a"), status=SessionStatus.ENDED)
    with pytest.raises(VoscusValidationError):
        res.complete(ended, status=SessionStatus.EXPIRED)


def test_run_different_terminal_status_raises():
    session = SessionsResource().start(agent_name="a")
    res = RunsResource()
    done = res.complete(res.start(session=session, objective="o"), status=RunStatus.SUCCEEDED)
    with pytest.raises(VoscusValidationError):
        res.complete(done, status=RunStatus.FAILED)


def test_repeated_completion_preserves_completed_at_and_summary():
    # Use a controllable clock so a second completion attempt would differ if it ran.
    times = iter([datetime(2026, 7, 22, 12, 0, 0, tzinfo=UTC),
                  datetime(2026, 7, 22, 13, 0, 0, tzinfo=UTC)])

    def clock() -> datetime:
        return next(times)

    session = SessionsResource().start(agent_name="a")
    res = RunsResource(clock=clock)
    done = res.complete(
        res.start(session=session, objective="o"), status=RunStatus.SUCCEEDED, summary="first"
    )
    original_completed_at = done.completed_at
    again = res.complete(done, status=RunStatus.SUCCEEDED)  # same status → unchanged
    assert again is done
    assert again.completed_at == original_completed_at
    assert again.summary == "first"


def test_is_terminal_property():
    assert not SessionsResource().start(agent_name="a").is_terminal
    session = SessionsResource().start(agent_name="a")
    assert isinstance(session, Session)
    run = RunsResource().start(session=session, objective="o")
    assert isinstance(run, Run)
    assert not run.is_terminal
