"""Authenticated persistent Session/Run lifecycle route regressions."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from tests.factories import make_action_dict
from voscus.app import create_app
from voscus.config import Config
from voscus.db.lifecycle_service import SessionRunLifecycleService
from voscus.db.store import connect_db, initialize_db


class LifecycleConfig(Config):
    TESTING = True
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1", "key-2": "agent-2"}
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"


def _app():
    return create_app(LifecycleConfig)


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
    seed = connect_db(db_path)
    initialize_db(seed)
    seed.close()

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
        assert verify.execute("SELECT COUNT(*) FROM projects").fetchone()[0] == 1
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
