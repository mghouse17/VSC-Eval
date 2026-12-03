"""The Session summary costs a fixed number of indexed statements.

Two separate guarantees, and neither implies the other:

* **Count.** A page of twelve Sessions with children must cost the same
  statements as a page of one. Deriving a summary per row would be a five-query
  N+1 arriving exactly when the endpoint became useful.
* **Shape.** Those statements must be answered from indexes. The newest-open-Run
  pick is the one that matters: without migration 043 SQLite searched ``runs``
  by ``owner_agent_id`` through an idempotency index and then sorted, so the
  cost grew with everything the agent had ever run.

The plan assertions run against the statements the repository **actually
emits**, captured by tracing. Asserting hand-written SQL would prove only that
the test author can spell the index; expression indexes match structurally, so a
divergence of one character between the DDL and the real query leaves both
artifacts individually correct and the query a full scan.
"""

from __future__ import annotations

import pytest

from tests.approvals_support import CURSOR_KEY
from tests.project_provisioning import provision_for_app
from tests.query_count_support import (
    assert_query_count_is_independent_of_page_size,
    count_queries,
    trace_queries,
)
from tests.session_child_support import (
    insert_action,
    insert_decision,
    insert_execution,
    project_id_for,
)
from voscus.db.lifecycle_repository import SqliteAgentReadRepository
from voscus.db.scopes import AgentProjectScope
from voscus.app import create_app
from voscus.config import Config


class _Cfg(Config):  # pylint: disable=too-few-public-methods,missing-class-docstring
    TESTING = True
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1"}
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_CURSOR_SIGNING_KEY = CURSOR_KEY


@pytest.fixture(name="app")
def _app():
    app = create_app(_Cfg)
    provision_for_app(app, project_key="project-1", agent_ids=("agent-1",))
    return app


def _headers(operation_key=None):
    headers = {"X-Voscus-API-Key": "key-1", "X-Voscus-Project-Key": "project-1"}
    if operation_key is not None:
        headers["Idempotency-Key"] = operation_key
    return headers


def _conn(app):
    return app.config["VOSCUS_DB_SERVICE"].connection


def _seed(app, count):
    """``count`` Sessions, each with an open Run and one full Action tree."""
    client = app.test_client()
    conn = _conn(app)
    project_id = project_id_for(conn, "project-1")
    session_ids = []
    for index in range(count):
        session_id = client.post(
            "/sessions", json={"agent_name": "codex"}, headers=_headers(f"s{index}"),
        ).get_json()["session_id"]
        run_id = client.post(
            f"/sessions/{session_id}/runs", json={"objective": "work"},
            headers=_headers(f"r{index}"),
        ).get_json()["run_id"]
        action_id = insert_action(
            conn, project_id=project_id, session_id=session_id, run_id=run_id,
        )
        decision_id = insert_decision(
            conn, action_id=action_id, project_id=project_id,
            session_id=session_id, run_id=run_id,
        )
        insert_execution(
            conn, action_id=action_id, decision_id=decision_id,
            project_id=project_id, status="succeeded",
        )
        session_ids.append(session_id)
    return client, session_ids


def _plan(conn, sql):
    return " ".join(
        row["detail"] for row in conn.execute("EXPLAIN QUERY PLAN " + sql)
    )


def _traced(app, call):
    """Every statement one read issues, parameter-expanded and EXPLAIN-able."""
    with trace_queries(_conn(app)) as log:
        call()
    return log


# --------------------------------------------------------------------------
# Cost.
# --------------------------------------------------------------------------


def test_the_listing_cost_does_not_grow_with_the_page(app):
    client, _ = _seed(app, 12)

    assert_query_count_is_independent_of_page_size(
        _conn(app),
        small=lambda: client.get("/sessions?limit=1", headers=_headers()),
        large=lambda: client.get("/sessions?limit=12", headers=_headers()),
        label="GET /sessions",
    )


def test_the_summary_read_is_two_statements_whatever_the_page(app):
    """One counts statement and one windowed pick -- never one per Session."""
    _client, session_ids = _seed(app, 6)
    conn = _conn(app)
    reads = SqliteAgentReadRepository(conn)
    scope = AgentProjectScope(
        project_id=project_id_for(conn, "project-1"), agent_id="agent-1",
    )

    _one, one_log = count_queries(
        conn, lambda: reads.session_summaries_for(
            scope=scope, session_ids=session_ids[:1],
        ),
    )
    _many, many_log = count_queries(
        conn, lambda: reads.session_summaries_for(
            scope=scope, session_ids=session_ids,
        ),
    )

    assert len(one_log) == len(many_log) == 2, many_log.summary()


def test_an_empty_page_issues_no_sql_at_all(app):
    conn = _conn(app)
    reads = SqliteAgentReadRepository(conn)
    scope = AgentProjectScope(
        project_id=project_id_for(conn, "project-1"), agent_id="agent-1",
    )

    summaries, log = count_queries(
        conn, lambda: reads.session_summaries_for(scope=scope, session_ids=[]),
    )

    assert summaries == {}
    assert log == []


def test_repeated_ids_are_asked_about_once(app):
    _client, session_ids = _seed(app, 1)
    conn = _conn(app)
    reads = SqliteAgentReadRepository(conn)
    scope = AgentProjectScope(
        project_id=project_id_for(conn, "project-1"), agent_id="agent-1",
    )

    summaries = reads.session_summaries_for(
        scope=scope, session_ids=session_ids * 4,
    )

    assert list(summaries) == session_ids


def test_a_session_outside_the_scope_gets_the_zero_summary(app):
    """The counts statement re-applies ownership rather than trusting the caller."""
    conn = _conn(app)
    reads = SqliteAgentReadRepository(conn)
    scope = AgentProjectScope(
        project_id=project_id_for(conn, "project-1"), agent_id="agent-1",
    )

    summaries = reads.session_summaries_for(
        scope=scope, session_ids=["not-a-session"],
    )

    assert summaries["not-a-session"].run_count == 0
    assert summaries["not-a-session"].active_run is None


# --------------------------------------------------------------------------
# Shape.
# --------------------------------------------------------------------------


def test_the_active_run_pick_is_indexed_and_never_sorts(app):
    """The defect migration 043 exists to remove, asserted on the real SQL."""
    client, _ = _seed(app, 3)
    log = _traced(app, lambda: client.get("/sessions", headers=_headers()))

    picks = [sql for sql in log if "ROW_NUMBER" in sql]
    assert picks, f"the active-Run pick was not observed:\n{log.summary()}"
    plan = _plan(_conn(app), picks[0])

    assert "idx_runs_session_active" in plan, plan
    assert "TEMP B-TREE" not in plan.upper(), (
        f"the active-Run pick acquired a sort step:\n{plan}"
    )


def test_every_count_branch_is_answered_from_an_index(app):
    client, _ = _seed(app, 3)
    log = _traced(app, lambda: client.get("/sessions", headers=_headers()))

    counts = [sql for sql in log if "execution_count" in sql]
    assert counts, f"the counts statement was not observed:\n{log.summary()}"
    plan = _plan(_conn(app), counts[0])

    # No branch may fall back to reading a whole child table.
    for table in ("runs", "actions", "decisions", "executions"):
        assert f"SCAN {table}" not in plan, f"{table} is fully scanned:\n{plan}"
    assert "idx_runs_session_active" in plan, plan


def test_the_completion_guard_is_indexed_on_every_path(app):
    client, session_ids = _seed(app, 1)
    # The Run guard answers first and would short-circuit the request before
    # the Execution guard ever ran, so the child Run is closed here.
    run_id = client.get(
        "/sessions", headers=_headers(),
    ).get_json()["sessions"][0]["active_run"]["run_id"]
    client.patch(
        f"/runs/{run_id}", json={"status": "succeeded"}, headers=_headers("fr"),
    )
    log = _traced(
        app,
        lambda: client.post(
            f"/sessions/{session_ids[0]}/complete", headers=_headers("finish"),
        ),
    )

    guards = [sql for sql in log if "FROM executions AS e" in sql]
    assert guards, f"the execution guard was not observed:\n{log.summary()}"
    plan = _plan(_conn(app), guards[0])

    for table in ("runs", "actions"):
        assert f"SCAN {table}" not in plan, f"{table} is fully scanned:\n{plan}"


# --------------------------------------------------------------------------
# A list read writes nothing.
# --------------------------------------------------------------------------


def test_the_listing_writes_nothing_and_opens_no_transaction(app):
    client, _ = _seed(app, 4)
    conn = _conn(app)
    before_changes = conn.total_changes
    before_audit = conn.execute(
        "SELECT COUNT(*) AS n FROM audit_log",
    ).fetchone()["n"]

    log = _traced(app, lambda: client.get("/sessions", headers=_headers()))

    assert log.of_kind("INSERT") == []
    assert log.of_kind("UPDATE") == []
    assert log.of_kind("DELETE") == []
    # total_changes covers any write the trace filter would have hidden.
    assert conn.total_changes == before_changes
    assert not conn.in_transaction
    assert conn.execute(
        "SELECT COUNT(*) AS n FROM audit_log",
    ).fetchone()["n"] == before_audit
