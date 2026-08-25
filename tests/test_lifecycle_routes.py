"""Authenticated persistent Session/Run lifecycle route regressions."""

from __future__ import annotations

import ast
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from tests.factories import make_action_dict
from voscus.app import create_app
from voscus.config import Config
from voscus.db import domain_store
from voscus.db.lifecycle_service import (
    LifecycleNotFoundError,
    SessionRunLifecycleService,
)
from voscus.db.store import connect_db, initialize_db
from tests.project_provisioning import provision_for_app, provision_project
from voscus.domain_model.action import ActorRef
from voscus.domain_model.enums import ActorType, RunStatus, SessionStatus
from voscus.domain_model.run import Run
from voscus.domain_model.session import Session


class LifecycleConfig(Config):
    TESTING = True
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1", "key-2": "agent-2"}
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"


# Every project key these tests present must be provisioned explicitly —
# Phase 2 does not create Projects on first use. "project-2" is granted to
# agent-1 only so the cross-project cases below are genuine authorization
# failures rather than unknown-key failures.
_TEST_PROJECTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("project-1", ("agent-1", "agent-2")),
    ("project-2", ("agent-1",)),
)


def _app():
    app = create_app(LifecycleConfig)
    for project_key, agent_ids in _TEST_PROJECTS:
        provision_for_app(app, project_key=project_key, agent_ids=agent_ids)
    return app


def _seed_db(db_path):
    """Initialize a file-backed DB and provision the shared test projects."""
    seed = connect_db(db_path)
    initialize_db(seed)
    for project_key, agent_ids in _TEST_PROJECTS:
        provision_project(seed, project_key=project_key, agent_ids=agent_ids)
    seed.close()


def _headers(key="key-1", operation_key="op-1", project="project-1"):
    headers = {"X-Voscus-API-Key": key, "Idempotency-Key": operation_key}
    if project is not None:
        headers["X-Voscus-Project-ID"] = project
    return headers


def test_session_and_run_lifecycle_is_persisted_and_replay_safe():
    app = _app()
    client = app.test_client()
    started = client.post(
        "/sessions", json={"agent_name": "codex", "metadata": {"repo": "x"}},
        headers=_headers(operation_key="session-start"),
    )
    assert started.status_code == 201
    session = started.get_json()
    replay = client.post(
        "/sessions", json={"agent_name": "codex", "metadata": {"repo": "x"}},
        headers=_headers(operation_key="session-start"),
    )
    assert replay.status_code == 200
    assert replay.get_json()["session_id"] == session["session_id"]

    run_started = client.post(
        f"/sessions/{session['session_id']}/runs",
        json={"objective": "remediate", "metadata": {"chunk": 1}},
        headers=_headers(operation_key="run-start"),
    )
    assert run_started.status_code == 201
    run = run_started.get_json()
    completed = client.patch(
        f"/runs/{run['run_id']}",
        json={"status": "succeeded", "summary": "done"},
        headers=_headers(operation_key="run-complete"),
    )
    assert completed.status_code == 200
    assert completed.get_json()["summary"] == "done"
    completed_replay = client.patch(
        f"/runs/{run['run_id']}",
        json={"status": "succeeded", "summary": "done"},
        headers=_headers(operation_key="run-complete"),
    )
    assert completed_replay.get_json()["completed_at"] == completed.get_json()["completed_at"]

    ended = client.patch(
        f"/sessions/{session['session_id']}", json={"status": "completed"},
        headers=_headers(operation_key="session-complete"),
    )
    assert ended.status_code == 200 and ended.get_json()["status"] == "completed"
    fetched = client.get(
        f"/sessions/{session['session_id']}",
        headers={"X-Voscus-API-Key": "key-1", "X-Voscus-Project-ID": "project-1"},
    )
    assert fetched.get_json()["completed_at"] == ended.get_json()["completed_at"]


def test_outer_keys_conflict_and_terminal_state_is_immutable():
    client = _app().test_client()
    first = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers=_headers(operation_key="same-key"),
    )
    conflict = client.post(
        "/sessions", json={"agent_name": "different"},
        headers=_headers(operation_key="same-key"),
    )
    assert conflict.status_code == 409
    assert conflict.get_json()["error"]["code"] == "idempotency_conflict"
    session_id = first.get_json()["session_id"]
    assert client.patch(
        f"/sessions/{session_id}", json={"status": "completed"},
        headers=_headers(operation_key="finish-key"),
    ).status_code == 200
    contradiction = client.patch(
        f"/sessions/{session_id}", json={"status": "expired"},
        headers=_headers(operation_key="different-finish-key"),
    )
    assert contradiction.status_code == 409
    assert contradiction.get_json()["error"]["code"] == "invalid_lifecycle_transition"


def test_agent_and_project_ownership_are_non_disclosing():
    client = _app().test_client()
    started = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers=_headers(operation_key="owned-session"),
    )
    session_id = started.get_json()["session_id"]
    for headers in (
        {"X-Voscus-API-Key": "key-2", "X-Voscus-Project-ID": "project-1"},
        {"X-Voscus-API-Key": "key-1", "X-Voscus-Project-ID": "project-2"},
    ):
        response = client.get(f"/sessions/{session_id}", headers=headers)
        assert response.status_code == 404
        assert session_id not in str(response.get_json())


def test_auth_idempotency_shape_and_secret_gate_fail_before_persistence():
    app = _app()
    client = app.test_client()
    assert client.post("/sessions", json={"agent_name": "codex"}).status_code == 401
    missing_key = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers={"X-Voscus-API-Key": "key-1"},
    )
    assert missing_key.status_code == 400
    unknown = client.post(
        "/sessions", json={"agent_name": "codex", "token": "not-accepted"},
        headers=_headers(operation_key="unknown-field"),
    )
    assert unknown.status_code == 400
    secret = client.post(
        "/sessions",
        json={
            "agent_name": "codex",
            "metadata": {"credential": "AKIAIOSFODNN7EXAMPLE"},
        },
        headers=_headers(operation_key="secret-field"),
    )
    assert secret.status_code == 400
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    assert conn.execute(
        "SELECT COUNT(*) FROM sessions WHERE owner_agent_id IS NOT NULL"
    ).fetchone()[0] == 0


def test_existing_run_replays_after_parent_session_ends_but_new_run_is_refused():
    client = _app().test_client()
    session = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers=_headers(operation_key="start-session"),
    ).get_json()
    path = f"/sessions/{session['session_id']}/runs"
    body = {"objective": "existing"}
    first = client.post(path, json=body, headers=_headers(operation_key="existing-run"))
    assert first.status_code == 201

    # A Session may not be declared COMPLETE while a child Run is still open --
    # that history would say the work finished successfully and that part of it
    # was still executing. This test used to end the Session with the Run left
    # RUNNING, which is the behaviour the guard now refuses.
    premature = client.patch(
        f"/sessions/{session['session_id']}", json={"status": "completed"},
        headers=_headers(operation_key="premature-end"),
    )
    assert premature.status_code == 409, premature.get_json()
    assert premature.get_json()["error"]["code"] == "session_has_running_runs"

    assert client.patch(
        f"/runs/{first.get_json()['run_id']}", json={"status": "succeeded"},
        headers=_headers(operation_key="end-existing-run"),
    ).status_code == 200
    client.patch(
        f"/sessions/{session['session_id']}", json={"status": "completed"},
        headers=_headers(operation_key="end-session"),
    )
    replay = client.post(path, json=body, headers=_headers(operation_key="existing-run"))
    assert replay.status_code == 200
    assert replay.get_json()["run_id"] == first.get_json()["run_id"]
    refused = client.post(
        path, json={"objective": "new"}, headers=_headers(operation_key="new-run"),
    )
    assert refused.status_code == 409


def test_concurrent_session_replay_creates_one_canonical_record(tmp_path):
    db_path = str(tmp_path / "lifecycle-race.db")
    _seed_db(db_path)
    before = connect_db(db_path)
    try:
        projects_before = before.execute("SELECT COUNT(*) FROM projects").fetchone()[0]
    finally:
        before.close()

    def create_once(_index):
        conn = connect_db(db_path)
        try:
            session, created = SessionRunLifecycleService(conn).start_session(
                agent_id="agent-1", project_scope="project-1", agent_name="codex",
                metadata={"repo": "x"}, operation_key="concurrent-session",
            )
            return session.session_id, created
        finally:
            conn.close()

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(create_once, range(8)))
    assert len({session_id for session_id, _created in results}) == 1
    assert sum(created for _session_id, created in results) == 1
    verify = connect_db(db_path)
    try:
        assert verify.execute(
            "SELECT COUNT(*) FROM sessions WHERE owner_agent_id = 'agent-1'"
        ).fetchone()[0] == 1
        # The race must not mint Projects. Compared against the provisioned
        # count rather than a literal: what matters is that eight concurrent
        # callers added none, not how many the fixture set up.
        assert verify.execute(
            "SELECT COUNT(*) FROM projects"
        ).fetchone()[0] == projects_before
    finally:
        verify.close()


def test_decision_is_atomically_linked_to_authenticated_session_and_run():
    app = _app()
    client = app.test_client()
    session = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers=_headers(operation_key="linked-session"),
    ).get_json()
    run = client.post(
        f"/sessions/{session['session_id']}/runs", json={"objective": "govern"},
        headers=_headers(operation_key="linked-run"),
    ).get_json()
    response = client.post(
        "/decisions",
        json={
            "action": make_action_dict(agent_id="agent-1"),
            "session_id": session["session_id"], "run_id": run["run_id"],
        },
        headers=_headers(operation_key="linked-decision"),
    )
    assert response.status_code == 200
    body = response.get_json()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    action = conn.execute(
        "SELECT project_id, session_id, run_id FROM actions WHERE action_id = ?",
        (body["action_id"],),
    ).fetchone()
    decision = conn.execute(
        "SELECT project_id, session_id, run_id FROM decisions WHERE decision_id = ?",
        (body["decision_id"],),
    ).fetchone()
    assert tuple(action) == tuple(decision)
    assert action["session_id"] == session["session_id"]
    assert action["run_id"] == run["run_id"]
    assert action["project_id"] is not None

    cross_agent = client.post(
        "/decisions",
        json={
            "action": make_action_dict(agent_id="agent-2"),
            "session_id": session["session_id"], "run_id": run["run_id"],
        },
        headers=_headers(key="key-2", operation_key="cross-agent-decision"),
    )
    assert cross_agent.status_code == 404


# --- docs/phase2-scope.md contract tests -------------------------------------
#
# Each test below pins a claim that docs/phase2-scope.md states normatively.
# If one fails, either the code regressed or the document is now wrong — fix
# both together, never just the test.


def test_multiple_runs_are_running_concurrently_in_one_session(tmp_path):
    """phase2-scope.md §4: multiple distinct Runs may be RUNNING at once within
    one Session. start_run gates only on the parent Session being active; it
    must not count, cap, or serialize sibling runs. Submission is concurrent to
    prove distinct idempotency keys are not collapsed into one another."""
    db_path = str(tmp_path / "concurrent-runs.db")
    _seed_db(db_path)

    opening = connect_db(db_path)
    try:
        session, created = SessionRunLifecycleService(opening).start_session(
            agent_id="agent-1", project_scope="project-1", agent_name="codex",
            metadata={}, operation_key="concurrent-parent",
        )
        assert created
        opening.commit()
    finally:
        opening.close()

    def start_once(index):
        conn = connect_db(db_path)
        try:
            run, was_created = SessionRunLifecycleService(conn).start_run(
                session.session_id, agent_id="agent-1", project_scope="project-1",
                objective=f"stage-{index}", metadata={},
                operation_key=f"concurrent-run-{index}",
            )
            conn.commit()
            return run.run_id, run.status, was_created
        finally:
            conn.close()

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(start_once, range(4)))

    assert len({run_id for run_id, _status, _created in results}) == 4
    assert all(created for _run_id, _status, created in results)
    assert {status for _run_id, status, _created in results} == {RunStatus.RUNNING}

    verify = connect_db(db_path)
    try:
        still_running = verify.execute(
            "SELECT COUNT(*) FROM runs WHERE session_id = ? AND status = 'running'",
            (session.session_id,),
        ).fetchone()[0]
        assert still_running == 4, "sibling runs must remain concurrently RUNNING"
    finally:
        verify.close()


def test_no_phase2_path_produces_pending_but_the_value_stays_reserved(tmp_path):
    """phase2-scope.md §7: every Session is created active and every Run is
    created running — no Phase 2 writer emits PENDING. The value is retained as
    a reserved schema_version 1.0 compatibility state, so the enums and the
    CHECK constraints must still accept it."""
    client = _app().test_client()
    session = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers=_headers(operation_key="pending-session"),
    ).get_json()
    assert session["status"] == "active"
    run = client.post(
        f"/sessions/{session['session_id']}/runs", json={"objective": "work"},
        headers=_headers(operation_key="pending-run"),
    ).get_json()
    assert run["status"] == "running"
    assert run["started_at"] is not None, "runs are created already started"

    conn = connect_db(str(tmp_path / "pending.db"))
    try:
        initialize_db(conn)
        provision_project(conn, project_key="project-1", agent_ids=("agent-1",))
        service = SessionRunLifecycleService(conn)
        created_session, _ = service.start_session(
            agent_id="agent-1", project_scope="project-1", agent_name="codex",
            metadata={}, operation_key="pending-scan-session",
        )
        service.start_run(
            created_session.session_id, agent_id="agent-1",
            project_scope="project-1", objective="work", metadata={},
            operation_key="pending-scan-run",
        )
        conn.commit()
        assert conn.execute(
            "SELECT COUNT(*) FROM sessions WHERE status = 'pending'"
        ).fetchone()[0] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM runs WHERE status = 'pending'"
        ).fetchone()[0] == 0

        # Reserved, not removed: both enum members survive, and a PENDING run
        # is still insertable through the domain model and the CHECK constraint.
        assert SessionStatus.PENDING.value == "pending"
        assert RunStatus.PENDING.value == "pending"
        reserved = Run(
            project_id=created_session.project_id,
            session_id=created_session.session_id,
            run_type="agent_task", status=RunStatus.PENDING,
            initiated_by="agent-1",
        )
        domain_store.insert_run(conn, reserved)
        conn.commit()
        assert domain_store.load_run(conn, reserved.run_id).status is RunStatus.PENDING
    finally:
        conn.close()


def test_session_actor_is_never_updated_after_insertion(tmp_path):
    """phase2-scope.md §3: a Session has exactly one actor and it is immutable.
    complete_session writes only status/ended_at/failure_*/summary — actor_json
    must be byte-identical across a terminal transition. Multi-agent sessions
    are deferred to Phase 6; this test is what makes that deferral safe."""
    conn = connect_db(str(tmp_path / "actor.db"))
    try:
        initialize_db(conn)
        provision_project(conn, project_key="project-1", agent_ids=("agent-1",))
        service = SessionRunLifecycleService(conn)
        session, _ = service.start_session(
            agent_id="agent-1", project_scope="project-1", agent_name="codex",
            metadata={}, operation_key="actor-session",
        )
        conn.commit()
        before = conn.execute(
            "SELECT actor_json FROM sessions WHERE session_id = ?",
            (session.session_id,),
        ).fetchone()["actor_json"]

        service.complete_session(
            session.session_id, agent_id="agent-1", project_scope="project-1",
            status=SessionStatus.COMPLETED, summary="done",
            operation_key="actor-complete",
        )
        conn.commit()
        after = conn.execute(
            "SELECT actor_json, status FROM sessions WHERE session_id = ?",
            (session.session_id,),
        ).fetchone()
        assert after["status"] == "completed"
        assert after["actor_json"] == before, "Session.actor must be immutable"

        # The domain object is frozen, so no in-process caller can mutate it.
        with pytest.raises(FrozenInstanceError):
            session.actor = None  # type: ignore[misc]
    finally:
        conn.close()


def _provisioning_counts(conn):
    """Row counts for every table an implicit-provisioning regression would write.

    Returned together so a test compares one value and cannot forget a table:
    projects (the Project itself), project_keys (the key binding), and
    api_project_scopes (the agent grant).
    """
    return {
        table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        for table in ("projects", "project_keys", "api_project_scopes")
    }


def test_unknown_project_key_creates_nothing(tmp_path):
    """Implicit Project creation is gone (phase2-scope.md 5.5, 10.2).

    This test replaces test_auto_project_creation_behavior_is_pinned, which
    pinned the old get-or-create behaviour and whose docstring pre-announced
    this inversion. What it pinned was a real hole: any authenticated agent
    could mint Projects by varying a header, and Project archival was a no-op
    because re-presenting an archived key produced a fresh Project.
    """
    conn = connect_db(str(tmp_path / "no-auto-project.db"))
    try:
        initialize_db(conn)
        service = SessionRunLifecycleService(conn)
        before = _provisioning_counts(conn)

        with pytest.raises(LifecycleNotFoundError):
            service.start_session(
                agent_id="agent-1", project_scope="never-provisioned",
                agent_name="codex", metadata={}, operation_key="unknown-key",
            )
        # Nothing was created on the way to failing. Compared against the
        # captured counts rather than literal zeroes: what matters is that the
        # refused call added nothing, not what the fixture started with.
        assert _provisioning_counts(conn) == before
        assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0

        # Leg 3 of the contract. Without it, a mutation that simply made every
        # resolution fail would satisfy the refusal above and still be wrong.
        provision_project(conn, project_key="provisioned", agent_ids=("agent-1",))
        session, created = service.start_session(
            agent_id="agent-1", project_scope="provisioned", agent_name="codex",
            metadata={}, operation_key="known-key",
        )
        conn.commit()
        assert created and session.session_id
        assert session.status is SessionStatus.ACTIVE
    finally:
        conn.close()


def test_an_agent_cannot_reach_a_project_it_was_not_granted(tmp_path):
    """A bound key is not enough; the agent needs a grant.

    Without this, removing auto-create would still leave a Project reachable
    by anyone who guessed its key -- a worse hole than the one being closed.
    """
    conn = connect_db(str(tmp_path / "ungranted.db"))
    try:
        initialize_db(conn)
        provision_project(conn, project_key="theirs", agent_ids=("agent-2",))
        service = SessionRunLifecycleService(conn)
        before = _provisioning_counts(conn)
        with pytest.raises(LifecycleNotFoundError):
            service.start_session(
                agent_id="agent-1", project_scope="theirs", agent_name="codex",
                metadata={}, operation_key="intrude",
            )
        assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
        # The refusal must not quietly grant what it just denied.
        assert _provisioning_counts(conn) == before

        # And the same agent succeeds once an operator grants it, so the
        # refusal is about the missing grant rather than a path that always
        # fails.
        provision_project(conn, project_key="theirs", agent_ids=("agent-1",))
        session, created = service.start_session(
            agent_id="agent-1", project_scope="theirs", agent_name="codex",
            metadata={}, operation_key="granted",
        )
        conn.commit()
        assert created and session.status is SessionStatus.ACTIVE
    finally:
        conn.close()


# --- no scheduler semantics --------------------------------------------------
#
# Concurrent sibling Runs are permitted. Voscus records and governs Runs; it
# does not serialize, schedule, prioritize, or allocate execution slots between
# them. The proof is deliberately behavioral -- overlapping RUNNING siblings and
# the byte-identity of the earlier Run -- and never an assertion about the shape
# of start_run's source. A later start_run may legitimately read session
# metadata, a last-activity timestamp, or run counts for metrics without
# becoming a scheduler; a test that pinned "only one session-state read" would
# fail while the contract still held.


def test_starting_a_sibling_run_leaves_the_existing_run_untouched():
    """phase2-scope.md §4: starting Run B must not complete, fail, pause, or
    otherwise touch Run A, and must not be refused because A is active. Three
    runs rather than two, so the absence of any sequencing is unambiguous."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers=_headers(operation_key="sibling-session"),
    ).get_json()
    path = f"/sessions/{session['session_id']}/runs"

    def start(objective, key):
        response = client.post(
            path, json={"objective": objective}, headers=_headers(operation_key=key),
        )
        assert response.status_code == 201, response.get_json()
        return response.get_json()["run_id"]

    def row(run_id):
        return dict(conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone())

    run_a = start("stage-a", "sibling-run-a")
    a_before = row(run_a)
    run_b = start("stage-b", "sibling-run-b")
    run_c = start("stage-c", "sibling-run-c")

    # Every durable field of A, not merely its status.
    assert row(run_a) == a_before, "starting a sibling Run must not mutate an existing Run"

    for run_id in (run_a, run_b, run_c):
        fetched = client.get(f"/runs/{run_id}", headers=_headers(operation_key="unused"))
        assert fetched.status_code == 200
        assert fetched.get_json()["status"] == "running"
    assert client.get(
        f"/sessions/{session['session_id']}", headers=_headers(operation_key="unused"),
    ).get_json()["status"] == "active"
    assert conn.execute(
        "SELECT COUNT(*) FROM runs WHERE session_id = ? AND status = 'running'",
        (session["session_id"],),
    ).fetchone()[0] == 3


def test_every_production_creation_path_commits_active_or_running(tmp_path):
    """L2/L3 stated as an enumeration rather than a sample.

    Every production entry point that can create a Session or a Run is listed
    here and asserted on its *committed* state. The writer inventory below only
    alarms when this enumeration goes stale; it proves nothing on its own.
    """
    app = _app()
    client = app.test_client()
    memory = app.config["VOSCUS_DB_SERVICE"].connection

    # Entry points 1 and 2: the HTTP routes.
    session = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers=_headers(operation_key="route-session"),
    ).get_json()
    run = client.post(
        f"/sessions/{session['session_id']}/runs", json={"objective": "work"},
        headers=_headers(operation_key="route-run"),
    ).get_json()
    assert memory.execute(
        "SELECT status FROM sessions WHERE session_id = ?", (session["session_id"],),
    ).fetchone()[0] == "active"
    assert memory.execute(
        "SELECT status FROM runs WHERE run_id = ?", (run["run_id"],),
    ).fetchone()[0] == "running"

    # Entry points 3 and 4: the service methods, which the routes delegate to
    # and which any future surface would also call.
    conn = connect_db(str(tmp_path / "entry-points.db"))
    try:
        initialize_db(conn)
        provision_project(conn, project_key="project-1", agent_ids=("agent-1",))
        service = SessionRunLifecycleService(conn)
        created_session, _ = service.start_session(
            agent_id="agent-1", project_scope="project-1", agent_name="codex",
            metadata={}, operation_key="service-session",
        )
        created_run, _ = service.start_run(
            created_session.session_id, agent_id="agent-1",
            project_scope="project-1", objective="work", metadata={},
            operation_key="service-run",
        )
        conn.commit()
        assert conn.execute(
            "SELECT status FROM sessions WHERE session_id = ?",
            (created_session.session_id,),
        ).fetchone()[0] == "active"
        assert conn.execute(
            "SELECT status, started_at FROM runs WHERE run_id = ?",
            (created_run.run_id,),
        ).fetchone()["status"] == "running"
        assert conn.execute(
            "SELECT COUNT(*) FROM sessions WHERE status = 'pending'"
        ).fetchone()[0] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM runs WHERE status = 'pending'"
        ).fetchone()[0] == 0
    finally:
        conn.close()


def test_the_known_lifecycle_writer_set_has_not_changed():
    """Diagnostic staleness alarm -- deliberately NOT acceptance-critical.

    It inventories production *callers* of the persistence primitives, not
    ``INSERT INTO`` sites. A new recovery path calling
    ``insert_run(conn, Run(status=RunStatus.PENDING, ...))`` leaves the SQL
    primitive in exactly one place, so a statement-level inventory would stay
    green while a new Phase 2 writer produced PENDING. The caller set is what
    changes.

    This test proves nothing semantic. When it fails, the change is not
    accepted until the new caller is classified: a Phase 2 creation path needs
    behavioral ACTIVE/RUNNING coverage in
    ``test_every_production_creation_path_commits_active_or_running``; a
    compatibility or internal path needs a documented reason the creation-state
    rules do not apply to it.
    """
    expected = {
        "insert_session": {"SessionRunLifecycleService.start_session"},
        "insert_run": {"SessionRunLifecycleService.start_run"},
    }
    found: dict[str, set[str]] = {name: set() for name in expected}

    def walk(node, stack, path):
        named = isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        if named:
            stack.append(node.name)
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
            if name in found:
                found[name].add(".".join(stack) or f"<module:{path.name}>")
        for child in ast.iter_child_nodes(node):
            walk(child, stack, path)
        if named:
            stack.pop()

    for source in sorted(Path("src/voscus").rglob("*.py")):
        walk(ast.parse(source.read_text(encoding="utf-8"), filename=str(source)), [], source)

    assert found == expected, (
        "A new production lifecycle persistence caller was added; classify it as "
        "a Phase 2 creation path or a compatibility/internal path and add "
        "behavioral ACTIVE/RUNNING coverage before accepting it. "
        f"Expected {expected}, found {found}."
    )


def test_a_reserved_pending_session_stays_readable():
    """The compatibility half of §7, for Sessions as well as Runs.

    PENDING is reserved, not removed: a historical or fixture-constructed
    PENDING Session must still round-trip through the domain model and the
    CHECK constraint. This is test-only fixture construction, deliberately not
    a writer -- which is exactly why ``domain_store.insert_session`` must not be
    changed to reject the value.
    """
    conn = connect_db(":memory:")
    try:
        initialize_db(conn)
        project_id = provision_project(
            conn, project_key="reserved", agent_ids=("agent-1",),
        )
        reserved = Session(
            project_id=project_id, source="test", status=SessionStatus.PENDING,
            actor=ActorRef(actor_type=ActorType.AGENT, actor_id="agent-1"),
        )
        domain_store.insert_session(conn, reserved)
        conn.commit()
        loaded = domain_store.load_session(conn, reserved.session_id)
        assert loaded is not None and loaded.status is SessionStatus.PENDING
    finally:
        conn.close()


def test_the_api_refuses_to_change_a_session_actor():
    """§3 at the public boundary: the update surface does not accept `actor` at
    all. Pinning the allowlist is the contract -- a widened allowlist is the
    cheapest way this invariant could be lost."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers=_headers(operation_key="actor-api-session"),
    ).get_json()
    before = conn.execute(
        "SELECT actor_json FROM sessions WHERE session_id = ?",
        (session["session_id"],),
    ).fetchone()["actor_json"]

    rejected = (
        {"status": "active", "actor": {"actor_type": "agent", "actor_id": "agent-2"}},
        {"status": "active", "agent_name": "mallory"},
        {"actor": {"actor_type": "agent", "actor_id": "agent-2"}},
    )
    for index, body in enumerate(rejected):
        response = client.patch(
            f"/sessions/{session['session_id']}", json=body,
            headers=_headers(operation_key=f"actor-api-{index}"),
        )
        assert response.status_code == 400, response.get_json()
        assert response.get_json()["error"]["code"] == "invalid_request"

    assert conn.execute(
        "SELECT actor_json FROM sessions WHERE session_id = ?",
        (session["session_id"],),
    ).fetchone()["actor_json"] == before


def test_direct_sql_cannot_reassign_a_session_actor(tmp_path):
    """§3 structurally, via migration 037.

    The service and the API both decline to touch actor_json, but until 037 a
    repair script or a future generic update helper could reassign a Session's
    provenance to another agent with one statement. Identity invariants get the
    same DB-level enforcement `sessions_project_is_immutable` already has.
    """
    conn = connect_db(str(tmp_path / "actor-sql.db"))
    try:
        initialize_db(conn)
        provision_project(conn, project_key="project-1", agent_ids=("agent-1",))
        service = SessionRunLifecycleService(conn)
        session, _ = service.start_session(
            agent_id="agent-1", project_scope="project-1", agent_name="codex",
            metadata={}, operation_key="actor-sql-session",
        )
        conn.commit()
        before = conn.execute(
            "SELECT actor_json FROM sessions WHERE session_id = ?",
            (session.session_id,),
        ).fetchone()["actor_json"]

        with pytest.raises(sqlite3.IntegrityError) as caught:
            with conn:
                conn.execute(
                    "UPDATE sessions SET actor_json = ? WHERE session_id = ?",
                    (
                        json.dumps({"actor_type": "agent", "actor_id": "mallory"}),
                        session.session_id,
                    ),
                )
        assert "actor is immutable" in str(caught.value)
        assert conn.execute(
            "SELECT actor_json FROM sessions WHERE session_id = ?",
            (session.session_id,),
        ).fetchone()["actor_json"] == before

        # Same-value updates stay a permitted no-op, matching every other
        # immutability trigger in this schema (they all compare with IS NOT).
        with conn:
            conn.execute(
                "UPDATE sessions SET actor_json = ? WHERE session_id = ?",
                (before, session.session_id),
            )
        assert conn.execute(
            "SELECT actor_json FROM sessions WHERE session_id = ?",
            (session.session_id,),
        ).fetchone()["actor_json"] == before
    finally:
        conn.close()


@pytest.mark.parametrize("terminal", ["completed", "failed", "cancelled", "expired"])
def test_no_terminal_session_accepts_a_new_run(terminal):
    """Every ratified terminal Session state refuses a new Run deterministically.

    The replay-after-termination half of this contract is covered by
    ``test_existing_run_replays_after_parent_session_ends_but_new_run_is_refused``
    and is not duplicated here. What this adds is the other three terminal
    states, which that test never reached.
    """
    client = _app().test_client()
    session = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers=_headers(operation_key=f"terminal-{terminal}-session"),
    ).get_json()
    # failed and cancelled require a stated reason; completed and expired do
    # not. Supplying it keeps this test about the terminal-Run barrier rather
    # than about the evidence rule, which has its own coverage.
    body = {"status": terminal}
    if terminal in ("failed", "cancelled"):
        body["summary"] = f"reason for {terminal}"
    ended = client.patch(
        f"/sessions/{session['session_id']}", json=body,
        headers=_headers(operation_key=f"terminal-{terminal}-end"),
    )
    assert ended.status_code == 200 and ended.get_json()["status"] == terminal
    refused = client.post(
        f"/sessions/{session['session_id']}/runs", json={"objective": "too late"},
        headers=_headers(operation_key=f"terminal-{terminal}-run"),
    )
    assert refused.status_code == 409
    assert refused.get_json()["error"]["code"] == "invalid_lifecycle_transition"
