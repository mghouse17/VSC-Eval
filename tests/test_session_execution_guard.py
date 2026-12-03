"""A Session cannot be declared COMPLETE over an unresolved Execution.

The Run guard cannot answer this question. An Execution's lifecycle is its own,
and two of its states -- ``timed_out`` and ``unknown`` -- are *unresolved*
rather than finished: reconciliation may still settle either as SUCCEEDED or
FAILED. Letting a Session claim success first records an outcome the system does
not know yet.

Three things this suite pins, because each is a different way to get it wrong:

* **Every status, enumerated.** Not "pending blocks" but all eight, so a status
  added later fails here rather than silently becoming non-blocking.
* **Every membership path.** Including the one an ordinary HTTP-created
  Execution actually uses, where ``session_id`` and ``run_id`` are both NULL and
  only the Action links it to the Session.
* **Only COMPLETED is gated.** Cancelling, failing and expiring stay available,
  with no cascade onto the children.
"""

from __future__ import annotations

import pytest

from tests.project_provisioning import provision_for_app
from tests.session_child_support import (
    insert_action,
    insert_decision,
    insert_execution,
    project_id_for,
)
from voscus.app import create_app
from voscus.config import Config
from voscus.db.lifecycle_service import _OPEN_EXECUTION_STATUSES
from voscus.domain_model.enums import (
    NON_TERMINAL_EXECUTION_STATUSES,
    TERMINAL_EXECUTION_STATUSES,
    ExecutionStatus,
)

_OPEN = sorted(status.value for status in NON_TERMINAL_EXECUTION_STATUSES)
_CLOSED = sorted(status.value for status in TERMINAL_EXECUTION_STATUSES)


class _Cfg(Config):  # pylint: disable=too-few-public-methods,missing-class-docstring
    TESTING = True
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1"}
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"


@pytest.fixture(name="app")
def _app():
    app = create_app(_Cfg)
    provision_for_app(app, project_key="project-1", agent_ids=("agent-1",))
    return app


def _headers(operation_key="op-1"):
    return {
        "X-Voscus-API-Key": "key-1",
        "Idempotency-Key": operation_key,
        "X-Voscus-Project-Key": "project-1",
    }


def _conn(app):
    return app.config["VOSCUS_DB_SERVICE"].connection


def _tree(app):
    """A Session with one Run, and the ids needed to hang children off it."""
    client = app.test_client()
    session_id = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers("start"),
    ).get_json()["session_id"]
    run_id = client.post(
        f"/sessions/{session_id}/runs", json={"objective": "work"},
        headers=_headers("run"),
    ).get_json()["run_id"]
    return client, session_id, run_id, project_id_for(_conn(app), "project-1")


def _finish_run(client, run_id, *, status="succeeded"):
    """Close the child Run, so the Run guard is out of the way."""
    return client.patch(
        f"/runs/{run_id}", json={"status": status}, headers=_headers("finish-run"),
    )


def _seed_execution(app, *, project_id, session_id, run_id, status, linkage):
    """One Execution reaching the Session by exactly ONE of the three paths."""
    conn = _conn(app)
    if linkage == "action":
        # The ordinary shape: the Action carries the hierarchy, the Execution
        # carries only project_id.
        action_id = insert_action(
            conn, project_id=project_id, session_id=session_id, run_id=run_id,
        )
        decision_id = insert_decision(
            conn, action_id=action_id, project_id=project_id,
            session_id=session_id, run_id=run_id,
        )
        return insert_execution(
            conn, action_id=action_id, decision_id=decision_id, status=status,
            project_id=project_id,
        )
    # For the direct and run paths the Action is deliberately standalone, so
    # the Action branch cannot be what blocks: each path is tested alone.
    action_id = insert_action(conn, project_id=None, session_id=None, run_id=None)
    decision_id = insert_decision(
        conn, action_id=action_id, project_id=None, session_id=None, run_id=None,
    )
    return insert_execution(
        conn, action_id=action_id, decision_id=decision_id, status=status,
        project_id=project_id,
        session_id=session_id if linkage == "session" else None,
        run_id=run_id if linkage == "run" else None,
    )


# --------------------------------------------------------------------------
# The vocabulary itself.
# --------------------------------------------------------------------------


def test_the_open_status_set_is_exactly_the_enum_complement():
    """A source contract, not a behaviour: the guard derives, never enumerates.

    If a future ExecutionStatus member is added, it is open here by default --
    the fail-closed direction -- and this test says so out loud.
    """
    assert set(_OPEN_EXECUTION_STATUSES) == set(_OPEN)
    assert set(_OPEN_EXECUTION_STATUSES) | set(_CLOSED) == {
        status.value for status in ExecutionStatus
    }
    assert not set(_OPEN_EXECUTION_STATUSES) & set(_CLOSED)


def test_unresolved_outcomes_are_open_not_finished():
    """``timed_out`` and ``unknown`` are the reason this guard is not trivial."""
    assert {"timed_out", "unknown"} <= set(_OPEN_EXECUTION_STATUSES)


# --------------------------------------------------------------------------
# Every status, both routes.
# --------------------------------------------------------------------------


@pytest.mark.parametrize("status", _OPEN)
@pytest.mark.parametrize("route", ["patch", "complete"])
def test_an_open_execution_refuses_completion_on_either_route(app, status, route):
    client, session_id, run_id, project_id = _tree(app)
    _finish_run(client, run_id)
    _seed_execution(
        app, project_id=project_id, session_id=session_id, run_id=run_id,
        status=status, linkage="action",
    )

    response = (
        client.patch(
            f"/sessions/{session_id}", json={"status": "completed"},
            headers=_headers("finish"),
        )
        if route == "patch" else
        client.post(f"/sessions/{session_id}/complete", headers=_headers("finish"))
    )

    assert response.status_code == 409
    assert response.get_json()["error"]["code"] == "session_has_open_executions"


@pytest.mark.parametrize("status", _CLOSED)
@pytest.mark.parametrize("route", ["patch", "complete"])
def test_a_resolved_execution_does_not_stand_in_the_way(app, status, route):
    client, session_id, run_id, project_id = _tree(app)
    _finish_run(client, run_id)
    _seed_execution(
        app, project_id=project_id, session_id=session_id, run_id=run_id,
        status=status, linkage="action",
    )

    response = (
        client.patch(
            f"/sessions/{session_id}", json={"status": "completed"},
            headers=_headers("finish"),
        )
        if route == "patch" else
        client.post(f"/sessions/{session_id}/complete", headers=_headers("finish"))
    )

    assert response.status_code == 200, response.get_json()
    assert response.get_json()["status"] == "completed"


# --------------------------------------------------------------------------
# Membership. Each path alone.
# --------------------------------------------------------------------------


@pytest.mark.parametrize("linkage", ["session", "run", "action"])
def test_each_membership_path_blocks_on_its_own(app, linkage):
    client, session_id, run_id, project_id = _tree(app)
    _finish_run(client, run_id)
    _seed_execution(
        app, project_id=project_id, session_id=session_id, run_id=run_id,
        status="executing", linkage=linkage,
    )

    response = client.post(
        f"/sessions/{session_id}/complete", headers=_headers("finish"),
    )

    assert response.status_code == 409, (
        f"the {linkage} membership path did not block completion"
    )


def test_an_execution_in_another_session_does_not_block(app):
    """Broad is not indiscriminate: the guard is still scoped to this Session."""
    client, session_id, run_id, project_id = _tree(app)
    _finish_run(client, run_id)
    other_session = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers("start-2"),
    ).get_json()["session_id"]
    other_run = client.post(
        f"/sessions/{other_session}/runs", json={"objective": "work"},
        headers=_headers("run-2"),
    ).get_json()["run_id"]
    _seed_execution(
        app, project_id=project_id, session_id=other_session, run_id=other_run,
        status="pending", linkage="action",
    )

    response = client.post(
        f"/sessions/{session_id}/complete", headers=_headers("finish"),
    )

    assert response.status_code == 200, response.get_json()


def test_the_refusal_names_no_execution_id(app):
    """The guard sees work the caller may not be able to list.

    Safety membership is broader than visible membership, so the message must
    not become a disclosure channel for rows the caller cannot otherwise reach.
    """
    client, session_id, run_id, project_id = _tree(app)
    _finish_run(client, run_id)
    execution_id = _seed_execution(
        app, project_id=project_id, session_id=session_id, run_id=run_id,
        status="unknown", linkage="action",
    )

    response = client.post(
        f"/sessions/{session_id}/complete", headers=_headers("finish"),
    )

    assert execution_id not in response.get_json()["error"]["message"]


# --------------------------------------------------------------------------
# Refusal is inert, and only COMPLETED is gated.
# --------------------------------------------------------------------------


def test_a_refused_completion_changes_nothing(app):
    """The check is inside the transaction, so a refusal writes no row at all."""
    client, session_id, run_id, project_id = _tree(app)
    _finish_run(client, run_id)
    _seed_execution(
        app, project_id=project_id, session_id=session_id, run_id=run_id,
        status="authorized", linkage="action",
    )
    conn = _conn(app)
    before_session = dict(conn.execute(
        "SELECT * FROM sessions WHERE session_id = ?", (session_id,),
    ).fetchone())
    before_events = conn.execute(
        "SELECT COUNT(*) AS n FROM audit_log",
    ).fetchone()["n"]

    client.post(f"/sessions/{session_id}/complete", headers=_headers("finish"))

    assert dict(conn.execute(
        "SELECT * FROM sessions WHERE session_id = ?", (session_id,),
    ).fetchone()) == before_session
    assert conn.execute(
        "SELECT COUNT(*) AS n FROM audit_log",
    ).fetchone()["n"] == before_events


@pytest.mark.parametrize(
    "status, summary",
    [("failed", "broke"), ("cancelled", "stopped"), ("expired", None)],
)
def test_the_other_terminal_outcomes_are_unaffected(app, status, summary):
    """They claim no success, so they gate on neither Runs nor Executions."""
    client, session_id, run_id, project_id = _tree(app)
    _seed_execution(
        app, project_id=project_id, session_id=session_id, run_id=run_id,
        status="executing", linkage="action",
    )
    body = {"status": status}
    if summary is not None:
        body["summary"] = summary

    response = client.patch(
        f"/sessions/{session_id}", json=body, headers=_headers("finish"),
    )

    assert response.status_code == 200, response.get_json()
    assert response.get_json()["status"] == status


def test_cancelling_leaves_the_open_children_exactly_as_they_were(app):
    """Cancellation is not a cascade. The children remain independently closable."""
    client, session_id, run_id, project_id = _tree(app)
    execution_id = _seed_execution(
        app, project_id=project_id, session_id=session_id, run_id=run_id,
        status="executing", linkage="action",
    )
    conn = _conn(app)
    run_before = dict(conn.execute(
        "SELECT * FROM runs WHERE run_id = ?", (run_id,),
    ).fetchone())
    execution_before = dict(conn.execute(
        "SELECT * FROM executions WHERE execution_id = ?", (execution_id,),
    ).fetchone())

    cancelled = client.post(
        f"/sessions/{session_id}/cancel", json={"summary": "abandoned"},
        headers=_headers("stop"),
    )

    assert cancelled.status_code == 200
    assert dict(conn.execute(
        "SELECT * FROM runs WHERE run_id = ?", (run_id,),
    ).fetchone()) == run_before
    assert dict(conn.execute(
        "SELECT * FROM executions WHERE execution_id = ?", (execution_id,),
    ).fetchone()) == execution_before
    # And the Run is still closable afterwards: the Session's end did not
    # strand it.
    assert _finish_run(client, run_id).status_code == 200


def test_the_run_guard_still_answers_first(app):
    """Two guards, one order. An open Run is reported as an open Run."""
    client, session_id, run_id, project_id = _tree(app)
    _seed_execution(
        app, project_id=project_id, session_id=session_id, run_id=run_id,
        status="pending", linkage="action",
    )

    response = client.post(
        f"/sessions/{session_id}/complete", headers=_headers("finish"),
    )

    assert response.status_code == 409
    assert response.get_json()["error"]["code"] == "session_has_running_runs"
    assert run_id in response.get_json()["error"]["message"]
