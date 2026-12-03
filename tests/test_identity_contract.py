"""Every governed entity has one stable, unique, immutable identifier.

Uniqueness was never in doubt -- all eight entities have declared a TEXT PRIMARY
KEY since their first migration. What was missing is the *stability* half: before
migration 041 exactly one of them (``projects``, via 039) refused to have its
identifier rewritten. A plain ``UPDATE ... SET session_id = ...`` renumbered
history silently, which is precisely the guarantee a durable read model has to
be able to lean on.

Identifiers are treated as **opaque strings** throughout. The current generators
are uuid7 (``new_id()``) and, for decisions and approvals, uuid4 -- but nothing
here asserts a version or a shape, because Phase 1 identifiers must keep working
and rewriting durable ids to fit a newer format is exactly what the compatibility
policy forbids.
"""

from __future__ import annotations

import sqlite3
from uuid import uuid4

import pytest

from tests.factories import make_action_dict
from tests.project_provisioning import provision_for_app
from voscus.app import create_app
from voscus.config import Config


class IdentityConfig(Config):
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1"}


def _headers(operation_key: str):
    return {
        "X-Voscus-API-Key": "key-1",
        "X-Voscus-Project-Key": "ident",
        "Idempotency-Key": operation_key,
    }


def _app():
    app = create_app(IdentityConfig)
    provision_for_app(app, project_key="ident", agent_ids=("agent-1",))
    return app


def _execution_for(conn, workspace, session, run):
    """Drive a real AgentRuntime so `executions` actually has a row.

    A skipped assertion is not coverage: the executions identity guarantee has to
    be exercised against a row a production writer produced, not asserted against
    an empty table.
    """
    from tests import agent_runtime_support as runtime_support
    from voscus.agent_runtime.models import RuntimeContext
    from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation

    (workspace / "a.txt").write_text("hello")
    project_id = conn.execute(
        "SELECT project_id FROM runs WHERE run_id = ?", (run["run_id"],),
    ).fetchone()["project_id"]
    runtime, _db, _ex = runtime_support.make_runtime(conn)
    context = RuntimeContext(
        actor=runtime_support.ACTOR, project_id=project_id,
        session_id=session["session_id"], run_id=run["run_id"],
    )
    return runtime.execute(
        runtime_support.fs_connector(workspace),
        FilesystemActionRequest(operation=FilesystemOperation.READ, path="a.txt"),
        context, operation_key=f"ident-exec-{run['run_id'][:8]}",
    )


def _full_tree(client, *, tag="t"):
    """A Project/Session/Run tree plus a linked Action, Decision and Approval."""
    session = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers(f"s-{tag}"),
    ).get_json()
    run = client.post(
        f"/sessions/{session['session_id']}/runs", json={"objective": "work"},
        headers=_headers(f"r-{tag}"),
    ).get_json()
    plain = client.post(
        "/decisions",
        json={"action": make_action_dict(id=uuid4(), agent_id="agent-1"),
              "session_id": session["session_id"], "run_id": run["run_id"]},
        headers=_headers(f"d-{tag}"),
    ).get_json()
    escalating = client.post(
        "/decisions",
        json={"action": make_action_dict(id=uuid4(), agent_id="agent-1",
                                         action_type="permission_grant",
                                         target_system="cloud"),
              "session_id": session["session_id"], "run_id": run["run_id"]},
        headers=_headers(f"e-{tag}"),
    ).get_json()
    assert escalating["decision"] == "ESCALATE", escalating
    return session, run, plain, escalating


# --- uniqueness -------------------------------------------------------------

# (table, id column). action_relationships and executions are covered through
# their own fixtures below; these are the ones a lifecycle request produces.
_PK_TABLES = [
    ("projects", "project_id"),
    ("sessions", "session_id"),
    ("runs", "run_id"),
    ("actions", "action_id"),
    ("decisions", "decision_id"),
    ("escalations", "escalation_id"),
    ("executions", "execution_id"),
    ("action_relationships", "relationship_id"),
]


@pytest.mark.parametrize("table,column", _PK_TABLES)
def test_every_entity_declares_a_unique_primary_key(table, column):
    """Structural, not incidental: the uniqueness is the schema's, not a test's."""
    app = _app()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    info = conn.execute(f"PRAGMA table_info({table})").fetchall()  # nosec B608
    primary = [row["name"] for row in info if row["pk"]]
    assert primary == [column], f"{table} must be keyed on {column}, got {primary}"


def test_distinct_requests_receive_distinct_identifiers():
    app = _app()
    client = app.test_client()
    _s1, r1, d1, _e1 = _full_tree(client, tag="a")
    _s2, r2, d2, _e2 = _full_tree(client, tag="b")
    assert r1["run_id"] != r2["run_id"]
    assert d1["action_id"] != d2["action_id"]
    assert d1["decision_id"] != d2["decision_id"]


def test_a_replay_returns_the_same_identifier_rather_than_minting_a_new_one():
    """Idempotency is about identity, not just status: the second call must not
    create a second Run that happens to look alike."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers("s-replay"),
    ).get_json()
    first = client.post(
        f"/sessions/{session['session_id']}/runs", json={"objective": "work"},
        headers=_headers("r-replay"),
    )
    second = client.post(
        f"/sessions/{session['session_id']}/runs", json={"objective": "work"},
        headers=_headers("r-replay"),
    )
    assert first.status_code == 201 and second.status_code == 200
    assert first.get_json()["run_id"] == second.get_json()["run_id"]
    assert conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 1


def test_concurrent_creation_on_one_key_yields_one_identifier(tmp_path):
    """Separate connections, so this is the real race rather than one cursor
    politely taking turns with itself."""
    from voscus.db.store import connect_db, initialize_db  # local: file-backed only
    from voscus.db.lifecycle_service import SessionRunLifecycleService
    from tests.project_provisioning import provision_project

    path = str(tmp_path / "identity.db")
    setup = connect_db(path)
    initialize_db(setup)
    provision_project(setup, project_key="ident", agent_ids=("agent-1",))
    service = SessionRunLifecycleService(setup)
    session, _ = service.start_session(
        agent_id="agent-1", project_scope="ident", agent_name="codex",
        metadata={}, operation_key="conc-session",
    )
    setup.commit()

    ids = []
    connections = [connect_db(path) for _ in range(2)]
    try:
        for conn in connections:
            run, _created = SessionRunLifecycleService(conn).start_run(
                session.session_id, agent_id="agent-1", project_scope="ident",
                objective="work", metadata={}, operation_key="conc-run",
            )
            conn.commit()
            ids.append(run.run_id)
        assert ids[0] == ids[1], "both callers must receive the same Run identity"
        assert setup.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 1
    finally:
        for conn in connections:
            conn.close()
        setup.close()


# --- immutability -----------------------------------------------------------

def _ids(conn):
    def one(sql):
        row = conn.execute(sql).fetchone()
        return row[0] if row else None
    return {
        "projects": ("project_id", one("SELECT project_id FROM projects LIMIT 1")),
        "sessions": ("session_id", one("SELECT session_id FROM sessions LIMIT 1")),
        "runs": ("run_id", one("SELECT run_id FROM runs LIMIT 1")),
        "actions": ("action_id", one("SELECT action_id FROM actions LIMIT 1")),
        "decisions": ("decision_id", one("SELECT decision_id FROM decisions LIMIT 1")),
        "escalations": ("escalation_id",
                        one("SELECT escalation_id FROM escalations LIMIT 1")),
    }


@pytest.mark.parametrize(
    "table",
    ["projects", "sessions", "runs", "actions", "decisions", "escalations"],
)
def test_an_identifier_cannot_be_rewritten(table):
    """The core Chunk B guarantee. Before migration 041 only `projects` refused."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    _full_tree(client, tag="imm")

    column, value = _ids(conn)[table]
    assert value is not None, f"{table} fixture must not be empty"
    # The message must name the immutability rule. Several of these rows are also
    # referenced by a foreign key, which raises IntegrityError too -- so a bare
    # `pytest.raises(IntegrityError)` would pass with the trigger deleted and
    # prove nothing about this contract.
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        with conn:
            conn.execute(
                f"UPDATE {table} SET {column} = ? WHERE {column} = ?",  # nosec B608
                (f"rewritten-{column}", value),
            )
    assert conn.execute(
        f"SELECT COUNT(*) FROM {table} WHERE {column} = ?",  # nosec B608
        (value,),
    ).fetchone()[0] == 1, "the original identifier must survive the refusal"


@pytest.mark.parametrize(
    "table,column",
    [
        ("projects", "project_id"),
        ("sessions", "session_id"),
        ("runs", "run_id"),
        ("actions", "action_id"),
        ("decisions", "decision_id"),
        ("escalations", "escalation_id"),
        ("executions", "execution_id"),
    ],
)
def test_creation_time_cannot_be_rewritten(table, column, tmp_path):
    """`created_at` is evidence of when a record entered the system.

    ``escalations`` is included. An earlier draft exempted it, arguing that
    ``expires_at >= created_at`` makes the two a pair and that freezing one
    would leave a past-due approval unrepresentable. That was wrong: an approval
    becomes past due because time passes, and its deadline is a separate,
    still-writable column. The exemption bought only a convenient fixture, and a
    fixture is not a reason to leave a creation time rewritable -- tests that
    need a historical approval now *record* one (``approvals_support.seed_at``)
    rather than rewriting a fresh one.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session, run, _plain, _esc = _full_tree(client, tag="created")
    _execution_for(conn, tmp_path, session, run)

    row = conn.execute(
        f"SELECT {column}, created_at FROM {table} LIMIT 1"  # nosec B608
    ).fetchone()
    assert row is not None, f"{table} fixture must not be empty"
    with pytest.raises(sqlite3.IntegrityError):
        with conn:
            conn.execute(
                f"UPDATE {table} SET created_at = ? WHERE {column} = ?",  # nosec B608
                ("2000-01-01T00:00:00+00:00", row[column]),
            )
    assert conn.execute(
        f"SELECT created_at FROM {table} WHERE {column} = ?",  # nosec B608
        (row[column],),
    ).fetchone()[0] == row["created_at"]


def test_an_approval_resolution_time_is_written_once():
    """resolved_at is an approval's terminal timestamp -- the analogue of a
    Session's ended_at -- so it may be set once and never rewritten."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    _full_tree(client, tag="resolve")
    escalation_id = conn.execute(
        "SELECT escalation_id FROM escalations LIMIT 1"
    ).fetchone()[0]

    with conn:  # first write: allowed
        conn.execute(
            "UPDATE escalations SET resolved_at = ? WHERE escalation_id = ?",
            ("2026-01-01T00:00:00+00:00", escalation_id),
        )
    with pytest.raises(sqlite3.IntegrityError):
        with conn:
            conn.execute(
                "UPDATE escalations SET resolved_at = ? WHERE escalation_id = ?",
                ("2027-01-01T00:00:00+00:00", escalation_id),
            )
    assert conn.execute(
        "SELECT resolved_at FROM escalations WHERE escalation_id = ?", (escalation_id,),
    ).fetchone()[0] == "2026-01-01T00:00:00+00:00"


def test_a_relationship_row_can_be_neither_updated_nor_deleted():
    """action_relationships needs no 041 trigger: migration 035 already forbids
    every UPDATE and DELETE, which is strictly stronger than identity
    immutability. Asserted here so the identity contract's coverage claim is
    complete rather than assumed."""
    from voscus.db import action_relationships

    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session, run, plain, escalating = _full_tree(client, tag="rel")
    project_id = conn.execute(
        "SELECT project_id FROM runs WHERE run_id = ?", (run["run_id"],),
    ).fetchone()["project_id"]
    relationship_id, created = action_relationships.record_parent_of(
        conn, parent_id=plain["action_id"], child_id=escalating["action_id"],
        project_id=project_id, created_by="agent-1",
    )
    assert created

    for statement, params in (
        ("UPDATE action_relationships SET relationship_id = ? WHERE relationship_id = ?",
         ("rewritten", relationship_id)),
        ("DELETE FROM action_relationships WHERE relationship_id = ?", (relationship_id,)),
    ):
        with pytest.raises(sqlite3.IntegrityError):
            with conn:
                conn.execute(statement, params)
    assert action_relationships.relationship_row(conn, relationship_id) is not None
