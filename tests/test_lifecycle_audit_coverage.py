"""Every lifecycle mutation has exactly one canonical audit position.

`docs/phase2-scope.md` 10.9 makes the timeline a reconstruction from
``audit_log`` rather than from the mutable state tables, because ``status``
answers *what is true now* and cannot answer *what happened, in what order*.
11.1 then names this coverage test as a prerequisite for the timeline endpoint
rather than a follow-up to it -- and the reason is worth stating plainly:
coverage that is merely *usually* there yields a timeline with silent holes,
which is worse than no timeline, because it looks complete.

So this file is the mapping, executable. For every lifecycle mutation it asserts
three things that are genuinely different: that an event exists, that there is
exactly **one**, and that it carries enough to reconstruct the mutation. A
replay must add none.

Terminal outcomes ride in ``metadata.status`` rather than in distinct event
types (10.9), so a reader must take the outcome from the metadata and never
infer it from the event name. That is asserted here too, because it is the part
a future timeline implementation is most likely to get wrong.
"""

from __future__ import annotations

import json

import pytest

from tests.project_provisioning import provision_project
from voscus.app import create_app
from voscus.config import Config
from voscus.db.audit_hash import verify_audit_chain
from voscus.db.lifecycle_service import (
    LifecycleTransitionError,
    SessionRunLifecycleService,
)
from voscus.domain_model.common import LifecycleError
from voscus.db.project_service import ProjectService
from voscus.db.store import connect_db, initialize_db
from voscus.domain_model.enums import RunStatus, SessionStatus

OPERATOR = "operator-alice"

# The mapping this chunk owes the timeline work. Terminal Session and Run
# outcomes deliberately share one event type each: proliferating types would
# make the reader's job harder, not easier, and the outcome is already in the
# metadata.
LIFECYCLE_EVENTS = {
    "project_created": "project_created",
    "project_updated": "project_updated",
    "project_archived": "project_archived",
    "session_started": "session_started",
    "session_completed": "session_completed",
    "session_failed": "session_completed",
    "session_cancelled": "session_completed",
    "session_expired": "session_completed",
    "run_started": "run_started",
    "run_completed": "run_completed",
}


class CoverageConfig(Config):
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_OPERATOR_KEYS = {"operator-key": OPERATOR}
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1"}


@pytest.fixture(name="env")
def _env(tmp_path):
    conn = connect_db(str(tmp_path / "coverage.db"))
    initialize_db(conn)
    yield conn
    conn.close()


def _events(conn, event_type: str) -> list[dict]:
    return [
        json.loads(row["metadata_json"] or "{}")
        for row in conn.execute(
            "SELECT metadata_json FROM audit_log WHERE event_type = ? ORDER BY rowid ASC",
            (event_type,),
        ).fetchall()
    ]


def _count(conn, event_type: str) -> int:
    return conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE event_type = ?", (event_type,),
    ).fetchone()[0]


# --- Project ----------------------------------------------------------------


def test_project_creation_update_and_archive_each_record_exactly_once(env):
    service = ProjectService(env)
    project, _ = service.create_project(
        project_key="covered", name="Covered", owner=OPERATOR,
        grant_agent_ids=("agent-1",), operation_key="c1",
    )
    service.update_project(
        project_id=project.project_id, fields={"name": "Renamed", "description": "d"},
        actor_id=OPERATOR,
    )
    service.archive_project(project_id=project.project_id, actor_id=OPERATOR)
    env.commit()

    created = _events(env, "project_created")
    assert len(created) == 1
    assert created[0]["project_id"] == project.project_id
    assert created[0]["project_key"] == "covered"

    updated = _events(env, "project_updated")
    assert len(updated) == 1
    assert updated[0]["project_id"] == project.project_id
    # Field NAMES, so the mutation is reconstructable, without copying values
    # into the audit log -- it is ordering evidence, not a second Project store.
    assert sorted(updated[0]["changed_fields"]) == ["description", "name"]
    assert "Renamed" not in json.dumps(updated[0])

    archived = _events(env, "project_archived")
    assert len(archived) == 1
    assert archived[0]["project_id"] == project.project_id
    assert archived[0]["old_status"] == "active"
    assert archived[0]["new_status"] == "archived"

    assert verify_audit_chain(env).valid is True


def test_project_replays_add_no_second_event(env):
    service = ProjectService(env)
    project, _ = service.create_project(
        project_key="replayed", name="Replayed", owner=OPERATOR, operation_key="r1",
    )
    env.commit()

    service.create_project(
        project_key="replayed", name="Replayed", owner=OPERATOR, operation_key="r1",
    )
    service.update_project(
        project_id=project.project_id, fields={"name": "Replayed"}, actor_id=OPERATOR,
    )
    service.archive_project(project_id=project.project_id, actor_id=OPERATOR)
    service.archive_project(project_id=project.project_id, actor_id=OPERATOR)
    env.commit()

    assert _count(env, "project_created") == 1
    assert _count(env, "project_updated") == 0, "a no-op update records nothing"
    assert _count(env, "project_archived") == 1


# --- Session and Run --------------------------------------------------------


@pytest.mark.parametrize(
    "terminal", ["completed", "failed", "cancelled", "expired"],
)
def test_every_session_outcome_records_one_event_carrying_its_status(env, terminal):
    """One event type, four outcomes, the outcome in the metadata.

    A timeline reader must take the outcome from ``metadata.status``. Inferring
    it from the event name would report every terminal Session as "completed",
    which is exactly the misreading this shape invites and this test forbids.
    """
    provision_project(env, project_key="s", agent_ids=("agent-1",))
    service = SessionRunLifecycleService(env)
    session, _ = service.start_session(
        agent_id="agent-1", project_scope="s", agent_name="codex",
        metadata={}, operation_key=f"start-{terminal}",
    )
    env.commit()

    started = _events(env, "session_started")
    assert len(started) == 1
    assert started[0]["session_id"] == session.session_id
    assert started[0]["project_id"] == session.project_id

    service.complete_session(
        session.session_id, agent_id="agent-1", project_scope="s",
        status=SessionStatus(terminal),
        summary="reason" if terminal in ("failed", "cancelled") else None,
        operation_key=f"end-{terminal}",
    )
    env.commit()

    completed = _events(env, "session_completed")
    assert len(completed) == 1
    assert completed[0]["session_id"] == session.session_id
    assert completed[0]["status"] == terminal, (
        "the outcome must be readable from metadata, not guessed from the type"
    )
    assert verify_audit_chain(env).valid is True


def test_run_start_and_completion_each_record_once(env):
    provision_project(env, project_key="r", agent_ids=("agent-1",))
    service = SessionRunLifecycleService(env)
    session, _ = service.start_session(
        agent_id="agent-1", project_scope="r", agent_name="codex",
        metadata={}, operation_key="run-session",
    )
    run, _ = service.start_run(
        session.session_id, agent_id="agent-1", project_scope="r",
        objective="work", metadata={}, operation_key="run-start",
    )
    service.complete_run(
        run.run_id, agent_id="agent-1", project_scope="r",
        status=RunStatus.SUCCEEDED, summary="done", operation_key="run-end",
    )
    env.commit()

    started = _events(env, "run_started")
    assert len(started) == 1
    assert started[0]["run_id"] == run.run_id
    assert started[0]["session_id"] == session.session_id
    assert started[0]["project_id"] == session.project_id

    completed = _events(env, "run_completed")
    assert len(completed) == 1
    assert completed[0]["run_id"] == run.run_id
    assert completed[0]["status"] == "succeeded"


def test_session_and_run_replays_add_no_second_event(env):
    provision_project(env, project_key="idem", agent_ids=("agent-1",))
    service = SessionRunLifecycleService(env)
    for _ in range(3):
        session, _ = service.start_session(
            agent_id="agent-1", project_scope="idem", agent_name="codex",
            metadata={}, operation_key="same-session",
        )
    run, _ = service.start_run(
        session.session_id, agent_id="agent-1", project_scope="idem",
        objective="work", metadata={}, operation_key="same-run",
    )
    for _ in range(3):
        service.start_run(
            session.session_id, agent_id="agent-1", project_scope="idem",
            objective="work", metadata={}, operation_key="same-run",
        )
        service.complete_run(
            run.run_id, agent_id="agent-1", project_scope="idem",
            status=RunStatus.SUCCEEDED, summary="done", operation_key="same-run-end",
        )
        service.complete_session(
            session.session_id, agent_id="agent-1", project_scope="idem",
            status=SessionStatus.COMPLETED, summary="done",
            operation_key="same-session-end",
        )
    env.commit()

    for event_type in ("session_started", "run_started", "run_completed",
                       "session_completed"):
        assert _count(env, event_type) == 1, event_type


# --- the mapping itself -----------------------------------------------------


def test_every_mapped_event_type_exists_in_the_vocabulary():
    """The mapping cannot name an event the system cannot write."""
    from voscus.db.store import _VALID_EVENT_TYPE
    unknown = sorted(set(LIFECYCLE_EVENTS.values()) - _VALID_EVENT_TYPE)
    assert not unknown, f"mapping names non-existent event type(s): {unknown}"


def test_no_authoritative_lifecycle_mutation_lacks_an_event(env):
    """The gate, stated as a sweep rather than as a checklist.

    Runs one of every lifecycle mutation and then asserts the audit log contains
    the full expected multiset -- so a transition that quietly stopped recording
    itself fails here even if its own dedicated test above were deleted.
    """
    app = create_app(CoverageConfig)
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    op = {"X-Voscus-Admin-Key": "operator-key", "Idempotency-Key": "sweep"}
    agent = {
        "X-Voscus-API-Key": "key-1", "X-Voscus-Project-Key": "sweep",
        "Idempotency-Key": "sweep-session",
    }

    project = client.post(
        "/projects",
        json={"project_key": "sweep", "name": "Sweep", "grant_agent_ids": ["agent-1"]},
        headers=op,
    ).get_json()
    client.patch(
        f"/projects/{project['project_id']}", json={"name": "Swept"},
        headers={"X-Voscus-Admin-Key": "operator-key"},
    )
    session = client.post("/sessions", json={"agent_name": "codex"}, headers=agent).get_json()
    run = client.post(
        f"/sessions/{session['session_id']}/runs", json={"objective": "work"},
        headers={**agent, "Idempotency-Key": "sweep-run"},
    ).get_json()
    client.patch(
        f"/runs/{run['run_id']}", json={"status": "succeeded"},
        headers={**agent, "Idempotency-Key": "sweep-run-end"},
    )
    client.patch(
        f"/sessions/{session['session_id']}", json={"status": "completed"},
        headers={**agent, "Idempotency-Key": "sweep-session-end"},
    )
    client.post(
        f"/projects/{project['project_id']}/archive",
        headers={"X-Voscus-Admin-Key": "operator-key"},
    )

    observed = {
        row["event_type"]: row["n"] for row in conn.execute(
            "SELECT event_type, COUNT(*) AS n FROM audit_log GROUP BY event_type"
        ).fetchall()
    }
    for event_type in sorted(set(LIFECYCLE_EVENTS.values())):
        assert observed.get(event_type) == 1, (
            f"{event_type} should appear exactly once, saw {observed.get(event_type)}"
        )
    assert verify_audit_chain(conn).valid is True


# --- Run terminal outcomes --------------------------------------------------


@pytest.mark.parametrize(
    "terminal", ["succeeded", "failed", "cancelled", "timed_out"],
)
def test_every_run_outcome_records_one_event_carrying_its_status(env, terminal):
    """One event type, four outcomes, the outcome in the metadata.

    ``run_completed`` is canonical for all four, so a timeline reader must take
    the result from ``metadata.status``. Inferring it from the event name would
    report every terminal Run as succeeded -- the misreading this shape invites
    and this test forbids.
    """
    provision_project(env, project_key="ro", agent_ids=("agent-1",))
    service = SessionRunLifecycleService(env)
    session, _ = service.start_session(
        agent_id="agent-1", project_scope="ro", agent_name="codex",
        metadata={}, operation_key=f"ro-session-{terminal}",
    )
    run, _ = service.start_run(
        session.session_id, agent_id="agent-1", project_scope="ro",
        objective="work", metadata={}, operation_key=f"ro-run-{terminal}",
    )
    service.complete_run(
        run.run_id, agent_id="agent-1", project_scope="ro",
        status=RunStatus(terminal),
        summary="reason" if terminal in ("failed", "cancelled") else None,
        operation_key=f"ro-end-{terminal}",
    )
    env.commit()

    completed = _events(env, "run_completed")
    assert len(completed) == 1
    assert completed[0]["run_id"] == run.run_id
    assert completed[0]["session_id"] == session.session_id
    assert completed[0]["status"] == terminal, (
        "the outcome must be readable from metadata, not guessed from the type"
    )
    assert verify_audit_chain(env).valid is True


def test_a_refused_run_transition_records_nothing(env):
    """A refusal is not a mutation, so it has no place in the ordering.

    Both refusal shapes are covered: an illegal transition and a missing terminal
    reason. Either emitting an event would put a state change in the timeline
    that never happened.
    """
    provision_project(env, project_key="refused", agent_ids=("agent-1",))
    service = SessionRunLifecycleService(env)
    session, _ = service.start_session(
        agent_id="agent-1", project_scope="refused", agent_name="codex",
        metadata={}, operation_key="refused-session",
    )
    run, _ = service.start_run(
        session.session_id, agent_id="agent-1", project_scope="refused",
        objective="work", metadata={}, operation_key="refused-run",
    )
    service.complete_run(
        run.run_id, agent_id="agent-1", project_scope="refused",
        status=RunStatus.SUCCEEDED, summary="done", operation_key="refused-end",
    )
    env.commit()
    events_before = _count(env, "run_completed")

    # Illegal transition: terminal -> terminal under a NEW key.
    with pytest.raises(LifecycleTransitionError):
        service.complete_run(
            run.run_id, agent_id="agent-1", project_scope="refused",
            status=RunStatus.FAILED, summary="reason", operation_key="new-key",
        )
    # Missing evidence on a fresh Run.
    other, _ = service.start_run(
        session.session_id, agent_id="agent-1", project_scope="refused",
        objective="other", metadata={}, operation_key="refused-run-2",
    )
    env.commit()
    with pytest.raises(LifecycleError):
        service.complete_run(
            other.run_id, agent_id="agent-1", project_scope="refused",
            status=RunStatus.CANCELLED, summary=None, operation_key="no-reason",
        )

    assert _count(env, "run_completed") == events_before
    assert verify_audit_chain(env).valid is True
