"""Project lifecycle: creation state, descriptive update, and archival.

Archival is the load-bearing idea here, and it is easy to get wrong in a way no
individual assertion catches: **archiving is retention, not deletion**. A test
that only checks ``status == 'archived'`` would pass against an implementation
that cascaded rows away, so the tests below assert on what must NOT have
changed -- governance-record counts, audit-row bytes, historical readability --
at least as hard as on what must have.

The other theme is that a mutation and its evidence are one commit. Fault
injection proves it: an audit append that fails must take the row change with
it, checked through a **fresh connection** so a rolled-back-but-cached value
cannot pass for a durable one.
"""

from __future__ import annotations

import ast
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from tests.project_provisioning import provision_project
from voscus.app import create_app
from voscus.config import Config
from voscus.db import domain_store
from voscus.db.audit_hash import verify_audit_chain
from voscus.db.lifecycle_service import ProjectArchivedError, SessionRunLifecycleService
from voscus.db.project_service import (
    ProjectConflictError,
    ProjectNotFoundError,
    ProjectOperatorReads,
    ProjectService,
)
from voscus.db.scopes import OperatorContext
from voscus.db.store import connect_db, initialize_db
from voscus.domain_model.common import LifecycleError
from voscus.domain_model.enums import ProjectStatus

OPERATOR = "operator-alice"


class ProjectLifecycleConfig(Config):
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_OPERATOR_KEYS = {"operator-key": OPERATOR}
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1"}


def _app():
    return create_app(ProjectLifecycleConfig)


def _op(operation_key: str | None = None):
    headers = {"X-Voscus-Admin-Key": "operator-key"}
    if operation_key is not None:
        headers["Idempotency-Key"] = operation_key
    return headers


def _agent(operation_key: str, project_key: str = "proj"):
    return {
        "X-Voscus-API-Key": "key-1",
        "X-Voscus-Project-Key": project_key,
        "Idempotency-Key": operation_key,
    }


def _conn(tmp_path, name="project-lifecycle.db"):
    conn = connect_db(str(tmp_path / name))
    initialize_db(conn)
    return conn


def _create(client, *, project_key="proj", name="Proj", **body):
    response = client.post(
        "/projects",
        json={"project_key": project_key, "name": name, **body},
        headers=_op(f"create-{project_key}"),
    )
    assert response.status_code == 201, response.get_json()
    return response.get_json()


def _events(conn, like="project_%"):
    return [
        row["event_type"] for row in conn.execute(
            "SELECT event_type FROM audit_log WHERE event_type LIKE ? ORDER BY rowid ASC",
            (like,),
        ).fetchall()
    ]


def _audit_rows(conn):
    """Every audit row as a plain tuple, in insertion order.

    Compared byte-for-byte after a mutation, so a rewritten hash or a reordered
    chain fails even though the row count is unchanged.
    """
    return [tuple(row) for row in conn.execute("SELECT * FROM audit_log ORDER BY rowid ASC")]


# --- creation state ---------------------------------------------------------


def test_every_new_project_is_committed_active_and_status_is_unsettable():
    """The creation-state anchor.

    ``POST /projects`` already refused a caller-supplied ``status`` through its
    field allowlist, but nothing asserted the value actually committed. Both
    halves are pinned here: an operator cannot choose the initial state, and the
    state that lands is ACTIVE -- on the row, not merely in the response body,
    because those are two different claims.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection

    body = _create(client)
    assert body["status"] == ProjectStatus.ACTIVE.value
    assert conn.execute(
        "SELECT status FROM projects WHERE project_id = ?", (body["project_id"],),
    ).fetchone()["status"] == ProjectStatus.ACTIVE.value

    refused = client.post(
        "/projects",
        json={"project_key": "chosen", "name": "Chosen", "status": "archived"},
        headers=_op("create-chosen"),
    )
    assert refused.status_code == 400, refused.get_json()
    assert refused.get_json()["error"]["code"] == "invalid_request"
    assert conn.execute(
        "SELECT COUNT(*) FROM projects WHERE project_id != ?", (body["project_id"],),
    ).fetchone()[0] == 0, "a refused creation must write nothing"


def test_the_service_commits_active_even_when_called_directly(tmp_path):
    """The route is not the only entry point, so the service is pinned too."""
    conn = _conn(tmp_path)
    try:
        project, created = ProjectService(conn).create_project(
            project_key="direct", name="Direct", owner=OPERATOR, operation_key="d1",
        )
        conn.commit()
        assert created and project.status is ProjectStatus.ACTIVE
        assert conn.execute(
            "SELECT status FROM projects WHERE project_id = ?", (project.project_id,),
        ).fetchone()["status"] == ProjectStatus.ACTIVE.value
    finally:
        conn.close()


# --- descriptive update -----------------------------------------------------


def test_allowlisted_fields_update_and_everything_else_is_refused():
    app = _app()
    client = app.test_client()
    created = _create(client, description="before", metadata={"k": "v"})
    project_id = created["project_id"]

    updated = client.patch(
        f"/projects/{project_id}",
        json={"name": "After", "description": "after", "metadata": {"k": "w"}},
        headers=_op(),
    )
    assert updated.status_code == 200, updated.get_json()
    assert updated.get_json()["name"] == "After"
    assert updated.get_json()["description"] == "after"
    assert updated.get_json()["metadata"] == {"k": "w"}

    # Identity and lifecycle state are not reachable from here. `status` is
    # named separately from the unknown-field case because it IS a Project
    # field -- it simply has its own route.
    status_refused = client.patch(
        f"/projects/{project_id}", json={"status": "archived"}, headers=_op(),
    )
    assert status_refused.status_code == 400
    assert "archive" in status_refused.get_json()["error"]["message"]

    for field, value in (
        ("project_id", "other"), ("created_at", "2020-01-01T00:00:00Z"),
        ("created_by", "mallory"), ("project_keys", ["x"]), ("nope", 1),
    ):
        refused = client.patch(
            f"/projects/{project_id}", json={field: value}, headers=_op(),
        )
        assert refused.status_code == 400, (field, refused.get_json())
        assert refused.get_json()["error"]["code"] == "invalid_request"


def test_an_update_leaves_every_unmentioned_field_byte_identical():
    """A PATCH must be a patch, not a replace."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    created = _create(client, description="keep me", metadata={"keep": True})
    project_id = created["project_id"]
    before = tuple(
        conn.execute("SELECT * FROM projects WHERE project_id = ?", (project_id,)).fetchone()
    )

    client.patch(f"/projects/{project_id}", json={"name": "Renamed"}, headers=_op())
    after = dict(
        conn.execute("SELECT * FROM projects WHERE project_id = ?", (project_id,)).fetchone()
    )
    before_row = dict(zip([c[0] for c in conn.execute(
        "SELECT * FROM projects LIMIT 0").description], before))
    for column, value in before_row.items():
        if column in ("name", "updated_at"):
            continue
        assert after[column] == value, f"{column} must not change"
    assert after["name"] == "Renamed"


def test_a_no_op_update_writes_nothing_at_all():
    """Convergent, so it needs no idempotency key -- and emits no event.

    A second ``project_updated`` for a request that changed nothing would put a
    mutation in the canonical ordering that never happened, which is exactly the
    kind of hole the timeline work cannot tolerate.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    created = _create(client, description="same")
    project_id = created["project_id"]

    client.patch(f"/projects/{project_id}", json={"name": "Renamed"}, headers=_op())
    events_before = _events(conn)
    row_before = tuple(
        conn.execute("SELECT * FROM projects WHERE project_id = ?", (project_id,)).fetchone()
    )

    for _ in range(3):
        replay = client.patch(
            f"/projects/{project_id}",
            json={"name": "Renamed", "description": "same"}, headers=_op(),
        )
        assert replay.status_code == 200, replay.get_json()

    assert _events(conn) == events_before, "a no-op PATCH must emit no event"
    assert tuple(
        conn.execute("SELECT * FROM projects WHERE project_id = ?", (project_id,)).fetchone()
    ) == row_before, "a no-op PATCH must not even bump updated_at"


def test_updating_an_unknown_project_is_a_named_404():
    client = _app().test_client()
    response = client.patch("/projects/missing", json={"name": "x"}, headers=_op())
    assert response.status_code == 404
    assert response.get_json()["error"]["code"] == "project_not_found"


def test_direct_sql_cannot_rewrite_project_identity(tmp_path):
    """Migration 039, the structural half of immutability.

    The route allowlist and the service both decline to touch these columns, but
    until 039 a repair script could rewrite a project_id that sessions, runs,
    actions, decisions, executions and project_keys all point at.
    """
    conn = _conn(tmp_path)
    try:
        project, _ = ProjectService(conn).create_project(
            project_key="immutable", name="Immutable", owner=OPERATOR, operation_key="i1",
        )
        conn.commit()
        for column, value in (
            ("project_id", "rewritten"), ("schema_version", "9.9"),
            ("created_at", "2000-01-01T00:00:00Z"), ("created_by", "mallory"),
        ):
            with pytest.raises(sqlite3.IntegrityError) as caught:
                with conn:
                    conn.execute(
                        f"UPDATE projects SET {column} = ? WHERE project_id = ?",  # nosec B608
                        (value, project.project_id),
                    )
            assert "immutable" in str(caught.value), column

        # Same-value writes stay a permitted no-op, matching every other
        # immutability trigger in this schema (all compare with IS NOT).
        with conn:
            conn.execute(
                "UPDATE projects SET created_by = ? WHERE project_id = ?",
                (OPERATOR, project.project_id),
            )
    finally:
        conn.close()


# --- archival ---------------------------------------------------------------


def test_archive_transitions_once_and_replays_without_a_second_event():
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    project_id = _create(client)["project_id"]

    archived = client.post(f"/projects/{project_id}/archive", headers=_op())
    assert archived.status_code == 200, archived.get_json()
    assert archived.get_json()["status"] == ProjectStatus.ARCHIVED.value
    assert _events(conn) == ["project_created", "project_archived"]

    for _ in range(3):
        replay = client.post(f"/projects/{project_id}/archive", headers=_op())
        assert replay.status_code == 200
        assert replay.get_json()["status"] == ProjectStatus.ARCHIVED.value
    assert _events(conn) == ["project_created", "project_archived"], (
        "archiving an archived Project must emit no second event"
    )


def test_archived_cannot_return_to_active_at_either_layer(tmp_path):
    """Refused by the transition matrix AND by migration 039's trigger.

    Two layers because they answer different questions: the service refuses the
    operation, the trigger refuses the write. Neither implies the other, and
    un-archiving would silently re-admit new Sessions to closed history.
    """
    conn = _conn(tmp_path)
    try:
        service = ProjectService(conn)
        project, _ = service.create_project(
            project_key="oneway", name="One way", owner=OPERATOR, operation_key="o1",
        )
        service.archive_project(project_id=project.project_id, actor_id=OPERATOR)
        conn.commit()

        from voscus.domain_model.lifecycle_transitions import validate_project_transition
        with pytest.raises(LifecycleError):
            validate_project_transition(ProjectStatus.ARCHIVED, ProjectStatus.ACTIVE)

        with pytest.raises(sqlite3.IntegrityError) as caught:
            with conn:
                conn.execute(
                    "UPDATE projects SET status = 'active' WHERE project_id = ?",
                    (project.project_id,),
                )
        assert "archived project cannot change status" in str(caught.value)
        assert domain_store.load_project(
            conn, project.project_id,
        ).status is ProjectStatus.ARCHIVED
    finally:
        conn.close()


def test_archiving_deletes_nothing_and_keeps_every_history_readable(tmp_path):
    """The central archival claim, asserted as an absence.

    Governance-record counts must be identical, every pre-existing audit row
    must be byte-identical and in the same order, and the audit log must grow by
    exactly one row -- the archival event itself. An implementation that
    cascaded rows away, or that rewrote history while archiving, fails here even
    though ``status`` would look right.
    """
    conn = _conn(tmp_path)
    try:
        project_id = provision_project(conn, project_key="hist", agent_ids=("agent-1",))
        lifecycle = SessionRunLifecycleService(conn)
        session, _ = lifecycle.start_session(
            agent_id="agent-1", project_scope="hist", agent_name="codex",
            metadata={}, operation_key="hist-session",
        )
        run, _ = lifecycle.start_run(
            session.session_id, agent_id="agent-1", project_scope="hist",
            objective="work", metadata={}, operation_key="hist-run",
        )
        conn.commit()

        counts_before = {
            table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]  # nosec B608
            for table in ("sessions", "runs", "actions", "decisions",
                          "escalations", "executions", "project_keys",
                          "api_project_scopes")
        }
        audit_before = _audit_rows(conn)

        ProjectService(conn).archive_project(project_id=project_id, actor_id=OPERATOR)
        conn.commit()

        counts_after = {
            table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]  # nosec B608
            for table in counts_before
        }
        assert counts_after == counts_before, "archiving must delete nothing"

        audit_after = _audit_rows(conn)
        assert audit_after[: len(audit_before)] == audit_before, (
            "archiving must not rewrite or reorder a single historical audit row"
        )
        assert len(audit_after) == len(audit_before) + 1, (
            "archiving appends exactly one event -- no more, no fewer"
        )
        assert conn.execute(
            "SELECT event_type FROM audit_log ORDER BY rowid DESC LIMIT 1",
        ).fetchone()["event_type"] == "project_archived"
        assert verify_audit_chain(conn).valid is True

        # Historical reads still work, through the production readers.
        assert domain_store.load_session(conn, session.session_id) is not None
        assert domain_store.load_run(conn, run.run_id) is not None
        reads = ProjectOperatorReads(
            conn, operator=OperatorContext(operator_id=OPERATOR),
        )
        assert reads.get_project(project_id=project_id).status is ProjectStatus.ARCHIVED
        assert len(reads.list_sessions_for_project(project_id=project_id)) == 1
        assert reads.project_keys(project_id=project_id) == ["hist"]
        assert lifecycle.get_session_for_agent(
            session.session_id, agent_id="agent-1", project_scope="hist",
        )[0].session_id == session.session_id
    finally:
        conn.close()


def test_an_archived_project_refuses_new_sessions_but_keeps_the_old_ones(tmp_path):
    """Archive stops NEW work; it does not cancel work already under way."""
    conn = _conn(tmp_path)
    try:
        project_id = provision_project(conn, project_key="closing", agent_ids=("agent-1",))
        lifecycle = SessionRunLifecycleService(conn)
        session_a, _ = lifecycle.start_session(
            agent_id="agent-1", project_scope="closing", agent_name="codex",
            metadata={}, operation_key="session-a",
        )
        conn.commit()

        ProjectService(conn).archive_project(project_id=project_id, actor_id=OPERATOR)
        conn.commit()

        with pytest.raises(ProjectArchivedError):
            lifecycle.start_session(
                agent_id="agent-1", project_scope="closing", agent_name="codex",
                metadata={}, operation_key="session-b",
            )

        # Session A is untouched: still ACTIVE, and still able to start Runs.
        # Archiving is not a cascade -- that would be orchestration.
        stored = domain_store.load_session(conn, session_a.session_id)
        assert stored.status.value == "active"
        run, created = lifecycle.start_run(
            session_a.session_id, agent_id="agent-1", project_scope="closing",
            objective="still going", metadata={}, operation_key="run-after-archive",
        )
        conn.commit()
        assert created and run.status.value == "running"
    finally:
        conn.close()


def test_the_archived_refusal_is_a_409_not_a_404():
    """Authorization runs first; lifecycle second.

    A caller holding a grant is entitled to know the Project exists, so hiding an
    archived Project behind a 404 would be a worse answer, not a safer one. A
    caller WITHOUT a grant still gets the non-disclosing 404.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    created = client.post(
        "/projects",
        json={"project_key": "proj", "name": "Proj", "grant_agent_ids": ["agent-1"]},
        headers=_op("create-proj"),
    ).get_json()
    client.post(f"/projects/{created['project_id']}/archive", headers=_op())

    refused = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_agent("s1"),
    )
    assert refused.status_code == 409, refused.get_json()
    assert refused.get_json()["error"]["code"] == "project_archived"

    ungranted = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers={**_agent("s2"), "X-Voscus-Project-Key": "never-provisioned"},
    )
    assert ungranted.status_code == 404
    assert ungranted.get_json()["error"]["code"] == "lifecycle_not_found"
    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0


def test_a_session_created_before_archival_still_replays_afterwards(tmp_path):
    """Replay returns history; it does not extend it.

    Refusing a replay because the Project has since been archived would mean a
    client that lost a response could never learn what it had already created.
    """
    conn = _conn(tmp_path)
    try:
        project_id = provision_project(conn, project_key="replay", agent_ids=("agent-1",))
        lifecycle = SessionRunLifecycleService(conn)
        session, created = lifecycle.start_session(
            agent_id="agent-1", project_scope="replay", agent_name="codex",
            metadata={"a": 1}, operation_key="same-key",
        )
        conn.commit()
        assert created

        ProjectService(conn).archive_project(project_id=project_id, actor_id=OPERATOR)
        conn.commit()
        events_before = len(_audit_rows(conn))

        replayed, created_again = lifecycle.start_session(
            agent_id="agent-1", project_scope="replay", agent_name="codex",
            metadata={"a": 1}, operation_key="same-key",
        )
        conn.commit()
        assert replayed.session_id == session.session_id
        assert created_again is False
        assert len(_audit_rows(conn)) == events_before, "a replay emits no event"

        with pytest.raises(ProjectArchivedError):
            lifecycle.start_session(
                agent_id="agent-1", project_scope="replay", agent_name="codex",
                metadata={"a": 1}, operation_key="a-new-key",
            )
    finally:
        conn.close()


def test_a_replay_after_the_grant_is_revoked_is_refused(tmp_path):
    """Authorization is resolved before the replay lookup.

    start_session used to check its replay row first, so an exact retry kept
    succeeding after the agent lost its grant. A replay hands back a record; the
    caller must still be entitled to it.
    """
    conn = _conn(tmp_path)
    try:
        provision_project(conn, project_key="revoked", agent_ids=("agent-1",))
        lifecycle = SessionRunLifecycleService(conn)
        session, _ = lifecycle.start_session(
            agent_id="agent-1", project_scope="revoked", agent_name="codex",
            metadata={}, operation_key="revoke-key",
        )
        conn.commit()

        # Replaying while still granted works.
        replayed, created = lifecycle.start_session(
            agent_id="agent-1", project_scope="revoked", agent_name="codex",
            metadata={}, operation_key="revoke-key",
        )
        assert replayed.session_id == session.session_id and created is False

        with conn:
            conn.execute(
                "DELETE FROM api_project_scopes WHERE agent_id = ? AND project_scope = ?",
                ("agent-1", "revoked"),
            )

        from voscus.db.lifecycle_service import LifecycleNotFoundError
        with pytest.raises(LifecycleNotFoundError):
            lifecycle.start_session(
                agent_id="agent-1", project_scope="revoked", agent_name="codex",
                metadata={}, operation_key="revoke-key",
            )
    finally:
        conn.close()


# --- the archive endpoint takes no body -------------------------------------


def test_archive_accepts_a_genuinely_bodyless_request():
    """The baseline the rejection must not break."""
    app = _app()
    client = app.test_client()
    project_id = _create(client)["project_id"]

    archived = client.post(f"/projects/{project_id}/archive", headers=_op())
    assert archived.status_code == 200, archived.get_json()
    assert archived.get_json()["status"] == ProjectStatus.ARCHIVED.value


@pytest.mark.parametrize(
    "kwargs,label",
    [
        ({"json": {}}, "empty JSON object"),
        ({"json": {"status": "active"}}, "JSON object with fields"),
        ({"json": []}, "JSON array"),
        ({"json": "archived"}, "bare JSON string"),
        ({"data": "hello", "content_type": "text/plain"}, "plain text"),
        ({"data": b"\x00\x01\x02", "content_type": "application/octet-stream"}, "binary"),
    ],
)
def test_archive_refuses_every_non_empty_body(kwargs, label):
    """Documented as bodyless, and now enforced as bodyless.

    ``{}`` is in this list deliberately. It is the shape most likely to be
    waved through as "empty enough", and waving it through is exactly how
    ``{"status": "active"}`` earns a 200 next: once the endpoint parses a body
    at all, the question becomes which keys to ignore.

    Nothing here is parsed as JSON -- the check is on raw bytes -- so the array,
    the bare string and the binary payload are refused by the same rule as the
    object, rather than by six special cases.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    project_id = _create(client)["project_id"]
    events_before = _events(conn)

    refused = client.post(f"/projects/{project_id}/archive", headers=_op(), **kwargs)
    assert refused.status_code == 400, (label, refused.get_json())
    assert refused.get_json()["error"]["code"] == "invalid_request"

    # A refused request is inert: the Project is untouched and nothing entered
    # the canonical ordering.
    assert conn.execute(
        "SELECT status FROM projects WHERE project_id = ?", (project_id,),
    ).fetchone()["status"] == ProjectStatus.ACTIVE.value
    assert _events(conn) == events_before


def test_archive_refuses_a_json_object_body():
    """The named killer for the archive-body mutation.

    Kept separate from the parametrised sweep so the mutation table can point at
    one node id rather than a bracketed case.
    """
    app = _app()
    client = app.test_client()
    project_id = _create(client)["project_id"]

    refused = client.post(
        f"/projects/{project_id}/archive", json={"status": "active"}, headers=_op(),
    )
    assert refused.status_code == 400, refused.get_json()
    assert refused.get_json()["error"]["code"] == "invalid_request"


def test_an_oversized_body_is_a_structured_413_that_keeps_the_request_id():
    """Size wins over emptiness, and the caller's request id survives.

    Two separate regressions live here. Without a blueprint handler, ``app.py``
    returns ``HTTPException`` unchanged -- deliberately -- so this came back as
    Werkzeug's HTML rather than the documented JSON envelope. And with the
    webhook blueprint's ``g``-only id lookup, it would have minted a fresh UUID:
    ``_context()`` resolves the request id but never stashes it in ``g``, and an
    oversized body never reaches ``_context()`` anyway.
    """
    app = _app()
    client = app.test_client()
    project_id = _create(client)["project_id"]
    oversized = b"x" * (app.config["MAX_CONTENT_LENGTH"] + 1024)

    response = client.post(
        f"/projects/{project_id}/archive", data=oversized,
        content_type="application/octet-stream",
        headers={**_op(), "X-Request-ID": "caller-supplied-rid"},
    )
    assert response.status_code == 413, response.status_code
    body = response.get_json()
    assert body is not None, "the 413 must be JSON, not Werkzeug's default HTML"
    assert body["error"]["code"] == "payload_too_large"
    assert body["request_id"] == "caller-supplied-rid", (
        "a valid caller request id must survive the size failure"
    )


@pytest.mark.parametrize(
    "headers,status,code",
    [
        ({}, 401, "missing_admin_key"),
        ({"X-Voscus-Admin-Key": "not-the-operator-key"}, 403, "invalid_admin_key"),
    ],
    ids=["no_credential", "wrong_credential"],
)
def test_authorization_is_decided_before_the_body_is_examined(headers, status, code):
    """Ordering, pinned to exact codes rather than a permissive set.

    An unauthorized caller sending a body must be told about the credential, not
    about the body. Asserting ``in (401, 403)`` would pass even if the two were
    swapped or if body validation ran first and returned 400 -- so the exact
    code is the assertion, and ``!= 400`` is the property that actually proves
    the ordering.
    """
    app = _app()
    client = app.test_client()
    project_id = _create(client)["project_id"]

    response = client.post(
        f"/projects/{project_id}/archive", json={"status": "active"}, headers=headers,
    )
    assert response.status_code == status, response.get_json()
    assert response.get_json()["error"]["code"] == code
    assert response.status_code != 400, (
        "body validation must not pre-empt the authorization boundary"
    )


def test_rejecting_a_body_does_not_disturb_replay_semantics():
    """A refused body leaves the endpoint exactly as idempotent as before."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    project_id = _create(client)["project_id"]

    assert client.post(f"/projects/{project_id}/archive", headers=_op()).status_code == 200
    assert client.post(
        f"/projects/{project_id}/archive", json={"anything": True}, headers=_op(),
    ).status_code == 400
    replay = client.post(f"/projects/{project_id}/archive", headers=_op())
    assert replay.status_code == 200
    assert replay.get_json()["status"] == ProjectStatus.ARCHIVED.value
    assert _events(conn) == ["project_created", "project_archived"], (
        "neither the refused body nor the replay may add a second event"
    )


# --- historical Projects ----------------------------------------------------


def test_a_project_predating_the_current_contract_stays_fully_usable(tmp_path):
    """Writer strictness must not become reader strictness.

    A Project provisioned before the current field contract carries no
    description and empty metadata. It must still read, update and archive --
    historical absence stays historical absence, and is never backfilled with an
    invented value to satisfy a newer rule.
    """
    conn = _conn(tmp_path)
    try:
        service = ProjectService(conn)
        project, _ = service.create_project(
            project_key="legacy", name="Legacy", owner="agent-1", operation_key="l1",
        )
        conn.commit()
        assert project.description is None and dict(project.metadata) == {}

        loaded = ProjectOperatorReads(
            conn, operator=OperatorContext(operator_id=OPERATOR),
        ).get_project(project_id=project.project_id)
        assert loaded.description is None

        updated, changed = service.update_project(
            project_id=project.project_id, fields={"description": "documented later"},
            actor_id=OPERATOR,
        )
        conn.commit()
        assert changed and updated.description == "documented later"

        archived, changed = service.archive_project(
            project_id=project.project_id, actor_id=OPERATOR,
        )
        conn.commit()
        assert changed and archived.status is ProjectStatus.ARCHIVED
        assert verify_audit_chain(conn).valid is True
    finally:
        conn.close()


# --- atomicity --------------------------------------------------------------


@pytest.mark.parametrize("operation", ["update", "archive"])
def test_a_failed_audit_append_rolls_the_project_mutation_back(tmp_path, monkeypatch, operation):
    """No durable lifecycle mutation without canonical evidence.

    Fault is injected at the audit append -- the last thing inside the
    transaction -- so a boundary that does not span the row write shows up
    immediately. State is read back through a FRESH connection: the mutating
    connection could otherwise report a value that was never committed.
    """
    db_path = str(tmp_path / f"atomic-{operation}.db")
    conn = connect_db(db_path)
    try:
        initialize_db(conn)
        service = ProjectService(conn)
        project, _ = service.create_project(
            project_key="atomic", name="Atomic", owner=OPERATOR,
            description="original", operation_key="a1",
        )
        conn.commit()

        def boom(*_args, **_kwargs):
            raise RuntimeError("injected audit failure")

        monkeypatch.setattr("voscus.db.project_service.append_audit_event", boom)
        with pytest.raises(RuntimeError, match="injected audit failure"):
            if operation == "update":
                service.update_project(
                    project_id=project.project_id, fields={"name": "Mutated"},
                    actor_id=OPERATOR,
                )
            else:
                service.archive_project(project_id=project.project_id, actor_id=OPERATOR)
    finally:
        conn.close()

    fresh = connect_db(db_path)
    try:
        row = fresh.execute(
            "SELECT name, status FROM projects WHERE project_id = ?",
            (project.project_id,),
        ).fetchone()
        assert row["name"] == "Atomic", "the row change must roll back with its evidence"
        assert row["status"] == ProjectStatus.ACTIVE.value
        assert _events(fresh) == ["project_created"]
        assert verify_audit_chain(fresh).valid is True
    finally:
        fresh.close()


# --- writer census ----------------------------------------------------------


def test_project_state_is_written_only_by_the_project_service():
    """Bounds the audit guarantee, which is scoped to the service by necessity.

    A SQLite trigger cannot append a hash-chained audit row, so the schema can
    enforce identity and direction but cannot compel evidence. "Every Project
    lifecycle mutation carries an event" is therefore true of mutations through
    ProjectService -- and this is what keeps that the only way in.

    Like ``test_the_known_lifecycle_writer_set_has_not_changed``, this proves
    nothing semantic on its own. When it fails, the new writer needs classifying
    before the change is accepted.
    """
    expected_callers = {"ProjectService.create_project"}
    found: set[str] = set()
    raw_updates: list[str] = []

    def walk(node, stack, path):
        named = isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        if named:
            stack.append(node.name)
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
            if name == "insert_project":
                found.add(".".join(stack) or f"<module:{path.name}>")
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if "UPDATE projects" in node.value and path.name != "project_service.py":
                raw_updates.append(f"{path}:{'.'.join(stack)}")
        for child in ast.iter_child_nodes(node):
            walk(child, stack, path)
        if named:
            stack.pop()

    for source in sorted(Path("src/voscus").rglob("*.py")):
        walk(ast.parse(source.read_text(encoding="utf-8"), filename=str(source)), [], source)

    assert found == expected_callers, (
        "A new production Project writer appeared; every Project mutation must go "
        "through ProjectService so it commits with its audit evidence. "
        f"Expected {expected_callers}, found {found}."
    )
    assert not raw_updates, (
        f"Raw 'UPDATE projects' outside ProjectService: {raw_updates}"
    )


def test_concurrent_archives_produce_exactly_one_event(tmp_path):
    """Eight racing archives, one transition, one event.

    ``immediate_transaction`` takes the write lock before the status read, so a
    loser cannot read ACTIVE and then write over the winner. Whichever arrives
    second sees ARCHIVED and takes the idempotent branch -- so the guarantee is
    "exactly one event", not merely "no crash".
    """
    db_path = str(tmp_path / "archive-race.db")
    seed = connect_db(db_path)
    try:
        initialize_db(seed)
        project, _ = ProjectService(seed).create_project(
            project_key="race", name="Race", owner=OPERATOR, operation_key="r1",
        )
        seed.commit()
        project_id = project.project_id
    finally:
        seed.close()

    def archive_once(_index):
        conn = connect_db(db_path)
        try:
            _, changed = ProjectService(conn).archive_project(
                project_id=project_id, actor_id=OPERATOR,
            )
            return changed
        finally:
            conn.close()

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(archive_once, range(8)))

    assert sum(1 for changed in results if changed) == 1, (
        "exactly one caller may perform the transition"
    )
    verify = connect_db(db_path)
    try:
        assert _events(verify) == ["project_created", "project_archived"]
        assert verify.execute(
            "SELECT status FROM projects WHERE project_id = ?", (project_id,),
        ).fetchone()["status"] == ProjectStatus.ARCHIVED.value
        assert verify_audit_chain(verify).valid is True
    finally:
        verify.close()


def test_update_and_archive_refuse_an_unknown_project(tmp_path):
    conn = _conn(tmp_path)
    try:
        service = ProjectService(conn)
        with pytest.raises(ProjectNotFoundError):
            service.update_project(project_id="nope", fields={"name": "x"}, actor_id=OPERATOR)
        with pytest.raises(ProjectNotFoundError):
            service.archive_project(project_id="nope", actor_id=OPERATOR)
    finally:
        conn.close()


def test_the_service_refuses_immutable_fields_even_without_the_route(tmp_path):
    """The allowlist lives in the service, not only in the HTTP layer."""
    conn = _conn(tmp_path)
    try:
        service = ProjectService(conn)
        project, _ = service.create_project(
            project_key="guard", name="Guard", owner=OPERATOR, operation_key="g1",
        )
        conn.commit()
        for field in ("status", "project_id", "created_at", "created_by", "settings"):
            with pytest.raises(ValueError, match="not mutable"):
                service.update_project(
                    project_id=project.project_id, fields={field: "x"}, actor_id=OPERATOR,
                )
        assert _events(conn) == ["project_created"]
    finally:
        conn.close()


def test_conflict_error_type_is_reachable_for_project_operations():
    """ProjectConflictError still means what the creation path uses it for."""
    assert issubclass(ProjectConflictError, RuntimeError)
