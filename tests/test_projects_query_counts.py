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
from voscus.db.project_service import ProjectOperatorReads, ProjectService
from voscus.db.scopes import OperatorContext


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
