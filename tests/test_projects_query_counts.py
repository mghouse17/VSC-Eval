"""`GET /projects` costs a fixed number of statements, not two per row.

The endpoint used to carry two stacked N+1s: `list_projects` selected ids and
called `load_project` per id, and the route then called `project_keys` per
Project. A 50-item page was roughly 101 statements to render 50 rows.

The assertion is **invariance** rather than an exact count: `assert count == 3`
fails on every harmless refactor while still passing if the count grows linearly
for some other reason. What actually encodes the guarantee is that one row and
many rows cost the same.
"""

from __future__ import annotations

import pytest

from tests.approvals_support import ADMIN_KEY, CURSOR_KEY
from tests.query_count_support import (
    assert_query_count_is_independent_of_page_size,
    count_queries,
)
from voscus.app import create_app
from voscus.config import Config
from voscus.db import domain_store
from voscus.db.lifecycle_service import SessionRunLifecycleService
from voscus.db.listing import ActionQuery, RunQuery, SessionQuery
from voscus.db.project_service import ProjectOperatorReads, ProjectService
from voscus.db.scopes import OperatorContext
from voscus.domain_model.action import ActorRef
from voscus.domain_model.enums import ActorType
from voscus.domain_model.run import Run
from voscus.domain_model.session import Session


def _reads(conn):
    return ProjectOperatorReads(
        conn, operator=OperatorContext(operator_id="operator-alice"),
    )


class _Cfg(Config):  # pylint: disable=too-few-public-methods,missing-class-docstring
    TESTING = True
    VOSCUS_ADMIN_KEY = ADMIN_KEY
    VOSCUS_OPERATOR_KEYS = {ADMIN_KEY: "operator-alice"}
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_CURSOR_SIGNING_KEY = CURSOR_KEY


def _headers():
    return {"X-Voscus-Admin-Key": ADMIN_KEY}


@pytest.fixture(name="app")
def _app():
    return create_app(_Cfg)


def _seed(conn, count, *, keys_each=1):
    service = ProjectService(conn)
    for index in range(count):
        project, _ = service.create_project(
            project_key=f"pk-{index}", name=f"Project {index}",
            owner="operator-alice", operation_key=f"op-{index}",
        )
        # A Project may carry several keys; the batched lookup must handle that
        # without asking again per key.
        for extra in range(1, keys_each):
            service.grant_agent(
                project_id=project.project_id, agent_id=f"agent-{extra}",
                project_key=f"pk-{index}", actor_id="operator-alice",
            )
    conn.commit()


def test_the_project_listing_cost_does_not_grow_with_the_page(app):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    _seed(conn, 12)
    client = app.test_client()

    assert_query_count_is_independent_of_page_size(
        conn,
        small=lambda: client.get("/projects?limit=1", headers=_headers()),
        large=lambda: client.get("/projects?limit=12", headers=_headers()),
        label="GET /projects",
    )


def test_the_cursor_project_listing_cost_does_not_grow_with_the_page(app):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    _seed(conn, 12)
    client = app.test_client()

    assert_query_count_is_independent_of_page_size(
        conn,
        small=lambda: client.get(
            "/projects?pagination=cursor&limit=1", headers=_headers(),
        ),
        large=lambda: client.get(
            "/projects?pagination=cursor&limit=12", headers=_headers(),
        ),
        label="GET /projects cursor mode",
    )


def test_the_listing_still_returns_every_project_and_its_keys(app):
    """Cheaper must not mean wrong: the batched read is checked for content."""
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    _seed(conn, 5)

    payload = app.test_client().get("/projects?limit=10", headers=_headers()).get_json()

    assert len(payload["projects"]) == 5
    for entry in payload["projects"]:
        assert entry["project_keys"], f"{entry['project_id']} lost its keys"
        assert entry["name"].startswith("Project ")


def test_the_batched_key_lookup_is_one_statement(app):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    _seed(conn, 8)
    reads = _reads(conn)
    ids = [project.project_id for project in reads.list_projects(limit=8)]

    _keys, log = count_queries(conn, lambda: reads.project_keys_for(project_ids=ids))

    assert len(log) == 1, log.summary()


def test_the_batched_key_lookup_agrees_with_the_per_project_one(app):
    """One derivation, two entry points -- they must not drift apart."""
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    _seed(conn, 4)
    reads = _reads(conn)
    ids = [project.project_id for project in reads.list_projects(limit=4)]

    batched = reads.project_keys_for(project_ids=ids)

    assert batched == {pid: reads.project_keys(project_id=pid) for pid in ids}


def test_a_project_with_no_keys_maps_to_an_empty_list(app):
    """Legal state: a Project with no keys is simply unreachable by any agent.

    Absent from the mapping and "has no keys" must not be the same thing, or the
    caller has to guess.
    """
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    reads = _reads(conn)

    assert reads.project_keys_for(project_ids=["no-such-project"]) == {"no-such-project": []}


def test_no_project_ids_issues_no_query(app):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    reads = _reads(conn)

    _keys, log = count_queries(conn, lambda: reads.project_keys_for(project_ids=[]))

    assert log == []


def test_the_batched_count_lookup_is_one_statement_and_empty_is_free(app):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    _seed(conn, 8)
    reads = _reads(conn)
    ids = [project.project_id for project in reads.list_projects(limit=8)]

    counts, log = count_queries(conn, lambda: reads.project_counts_for(project_ids=ids))
    empty, empty_log = count_queries(
        conn, lambda: reads.project_counts_for(project_ids=[]),
    )

    assert len(log) == 1, log.summary()
    assert set(counts) == set(ids)
    assert empty == {}
    assert empty_log == []


def test_counts_match_unfiltered_operator_reads_and_exclude_unlinked_actions(app):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    project, _ = ProjectService(conn).create_project(
        project_key="mixed", name="Mixed agents", owner="operator-alice",
        grant_agent_ids=("agent-1", "agent-2"), operation_key="mixed-project",
    )
    zero, _ = ProjectService(conn).create_project(
        project_key="zero", name="No children", owner="operator-alice",
        operation_key="zero-project",
    )
    lifecycle = SessionRunLifecycleService(conn)
    linked = []
    for index, agent_id in enumerate(("agent-1", "agent-1", "agent-2")):
        session, _ = lifecycle.start_session(
            agent_id=agent_id, project_scope="mixed", agent_name=agent_id,
            metadata={}, operation_key=f"session-{index}",
        )
        run, _ = lifecycle.start_run(
            session.session_id, agent_id=agent_id, project_scope="mixed",
            objective="work", metadata={}, operation_key=f"run-{index}",
        )
        linked.append((session.session_id, run.run_id, agent_id))
    # Canonical records inserted before the managed lifecycle columns existed
    # have no owner_agent_id. Operator counts and traversals still include them.
    legacy_session = Session(
        project_id=project.project_id,
        actor=ActorRef(actor_type=ActorType.AGENT, actor_id="legacy-agent"),
        source="legacy",
    )
    legacy_run = Run(
        project_id=project.project_id, session_id=legacy_session.session_id,
        run_type="legacy", initiated_by="legacy-agent",
    )
    domain_store.insert_session(conn, legacy_session)
    domain_store.insert_run(conn, legacy_run)
    for index, (session_id, run_id, agent_id) in enumerate(linked[:2]):
        conn.execute(
            """INSERT INTO actions (
                   action_id, timestamp, agent_id, action_type, target_system,
                   target_resource, payload_json, project_id, session_id, run_id
               ) VALUES (?, '2026-01-01T00:00:00+00:00', ?, 'file_read',
                         'filesystem', '/tmp/x', '{}', ?, ?, ?)""",
            (f"linked-{index}", agent_id, project.project_id, session_id, run_id),
        )
    conn.execute(
        """INSERT INTO actions (
               action_id, timestamp, agent_id, action_type, target_system,
               target_resource, payload_json
           ) VALUES ('legacy-unlinked', '2026-01-01T00:00:00+00:00', 'agent-1',
                     'file_read', 'filesystem', '/tmp/x', '{}')""",
    )
    conn.commit()

    entries = app.test_client().get(
        "/projects?limit=10", headers=_headers(),
    ).get_json()["projects"]
    by_id = {entry["project_id"]: entry for entry in entries}
    assert (by_id[project.project_id]["session_count"],
            by_id[project.project_id]["run_count"],
            by_id[project.project_id]["action_count"]) == (4, 4, 2)
    assert (by_id[zero.project_id]["session_count"],
            by_id[zero.project_id]["run_count"],
            by_id[zero.project_id]["action_count"]) == (0, 0, 0)

    reads = _reads(conn)
    sessions, _ = reads.list_sessions_page(
        project_id=project.project_id, query=SessionQuery(limit=200),
    )
    runs, _ = reads.list_runs_page(
        project_id=project.project_id, query=RunQuery(limit=200),
    )
    actions, _ = reads.list_actions_page(
        project_id=project.project_id, query=ActionQuery(limit=200),
    )
    assert (len(sessions), len(runs), len(actions)) == (4, 4, 2)


def test_the_listing_writes_nothing(app):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    _seed(conn, 3)
    before = conn.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"]

    _response, log = count_queries(
        conn, lambda: app.test_client().get("/projects", headers=_headers()),
    )

    assert log.of_kind("INSERT") == []
    assert log.of_kind("UPDATE") == []
    assert conn.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"] == before
