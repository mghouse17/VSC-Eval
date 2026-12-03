"""The SQL emitted by Project listing stays on its intended indexes."""

from __future__ import annotations

import pytest

from tests.approvals_support import ADMIN_KEY, CURSOR_KEY
from tests.query_count_support import trace_queries
from voscus.app import create_app
from voscus.config import Config
from voscus.db.project_service import ProjectService


class _Cfg(Config):  # pylint: disable=too-few-public-methods,missing-class-docstring
    TESTING = True
    VOSCUS_ADMIN_KEY = ADMIN_KEY
    VOSCUS_OPERATOR_KEYS = {ADMIN_KEY: "operator-alice"}
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_CURSOR_SIGNING_KEY = CURSOR_KEY


@pytest.fixture(name="app")
def _app():
    app = create_app(_Cfg)
    service = ProjectService(app.config["VOSCUS_DB_SERVICE"].connection)
    for index in range(4):
        service.create_project(
            project_key=f"project-{index}", name=f"Project {index}",
            owner="operator-alice", operation_key=f"create-{index}",
        )
    return app


def _headers():
    return {"X-Voscus-Admin-Key": ADMIN_KEY}


def _plan(conn, statement):
    return " ".join(
        row["detail"] for row in conn.execute("EXPLAIN QUERY PLAN " + statement)
    )


@pytest.mark.parametrize("cursor_mode", [False, True])
def test_real_project_page_statement_uses_created_index_without_sort(app, cursor_mode):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    client = app.test_client()
    path = "/projects?limit=2"
    if cursor_mode:
        first = client.get(
            "/projects?pagination=cursor&limit=2&status=active"
            "&created_from=2000-01-01T00:00:00Z&created_to=2100-01-01T00:00:00Z",
            headers=_headers(),
        ).get_json()
        path = (
            "/projects?limit=2&status=active"
            "&created_from=2000-01-01T00:00:00Z&created_to=2100-01-01T00:00:00Z"
            f"&cursor={first['next_cursor']}"
        )

    with trace_queries(conn) as log:
        response = client.get(path, headers=_headers())

    assert response.status_code == 200
    statements = [
        sql for sql in log
        if "FROM projects" in sql and "ORDER BY" in sql and "COUNT(*)" not in sql
    ]
    assert statements, log.summary()
    plan = _plan(conn, statements[0])
    assert "idx_projects_created" in plan, plan
    assert "TEMP B-TREE" not in plan.upper(), plan


def test_real_counts_statement_uses_covering_child_indexes(app):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    with trace_queries(conn) as log:
        response = app.test_client().get("/projects?limit=4", headers=_headers())

    assert response.status_code == 200
    statements = [
        sql for sql in log
        if "SELECT p.project_id" in sql and "COUNT(*) FROM sessions" in sql
    ]
    assert len(statements) == 1, log.summary()
    plan = _plan(conn, statements[0])
    upper = plan.upper()
    for alias in ("S", "R", "A"):
        assert f"SEARCH {alias} USING COVERING INDEX" in upper, plan
        assert f"SCAN {alias}" not in upper, plan

