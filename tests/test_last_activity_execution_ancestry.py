"""An Execution reaches its Session and Run through its Action, too.

``executions.session_id`` and ``run_id`` are nullable and carry no hierarchy
trigger, and ``POST /executions`` passes only ``project_id`` -- so the ordinary
Execution under a Session has NULL in both. A derivation trusting those columns
sees nothing for perfectly normal traffic: the Session-completion guard would
treat that Execution as open while its transitions never moved the Session's
``last_activity_at``. One record, two contradictory stories.

The counterpart contract is here as well, because the two are easy to conflate:
activity is **entity-scoped**. Another agent's Execution under a shared Session
advances that Session's activity, while the agent-scoped ``execution_count`` on
``GET /sessions`` ignores it. That difference is deliberate -- the same helper
serves the operator detail routes, where filtering by agent would be wrong.
"""

from __future__ import annotations

import pytest

from tests.project_provisioning import provision_project
from tests.query_count_support import count_queries
from tests.session_child_support import (
    insert_action,
    insert_decision,
    insert_execution,
    insert_run_row,
    insert_session_row,
    project_id_for,
)
from voscus.db.last_activity import (
    last_activity_for,
    run_last_activity_at,
    session_last_activity_at,
)
from voscus.db.store import connect_db, initialize_db

_LATER = "2099-06-01 12:00:00"
_EARLIER = "2099-01-01 00:00:00"


@pytest.fixture(name="db")
def _db(tmp_path):
    conn = connect_db(str(tmp_path / "ancestry.db"))
    initialize_db(conn)
    provision_project(conn, project_key="project-1", agent_ids=("agent-1", "agent-2"))
    try:
        yield conn
    finally:
        conn.close()


def _tree(db, *, agent_id="agent-1", created_at=_EARLIER):
    """A Session, a Run, and a linked Action ready to carry an Execution."""
    project_id = project_id_for(db, "project-1")
    session_id = insert_session_row(
        db, project_id=project_id, started_at=created_at, owner_agent_id=agent_id,
    )
    run_id = insert_run_row(
        db, project_id=project_id, session_id=session_id,
        owner_agent_id=agent_id, created_at=created_at, started_at=created_at,
    )
    action_id = insert_action(
        db, project_id=project_id, session_id=session_id, run_id=run_id,
        agent_id=agent_id, created_at=created_at,
    )
    decision_id = insert_decision(
        db, action_id=action_id, project_id=project_id,
        session_id=session_id, run_id=run_id, created_at=created_at,
    )
    return project_id, session_id, run_id, action_id, decision_id


def test_an_execution_linked_only_by_its_action_advances_the_session(db):
    """The ordinary HTTP shape, which the direct branches cannot see."""
    project_id, session_id, _run, action_id, decision_id = _tree(db)
    before = session_last_activity_at(db, session_id)

    insert_execution(
        db, action_id=action_id, decision_id=decision_id,
        project_id=project_id, status="succeeded", created_at=_LATER,
    )

    after = session_last_activity_at(db, session_id)
    assert after is not None and before is not None
    assert after > before
    assert after.strftime("%Y-%m-%d") == "2099-06-01"


def test_it_advances_the_run_as_well(db):
    project_id, _session, run_id, action_id, decision_id = _tree(db)
    before = run_last_activity_at(db, run_id)

    insert_execution(
        db, action_id=action_id, decision_id=decision_id,
        project_id=project_id, status="succeeded", created_at=_LATER,
    )

    after = run_last_activity_at(db, run_id)
    assert after is not None and before is not None
    assert after > before


def test_a_later_transition_moves_it_again(db):
    """Every transition column counts, not only creation."""
    project_id, session_id, _run, action_id, decision_id = _tree(db)
    execution_id = insert_execution(
        db, action_id=action_id, decision_id=decision_id,
        project_id=project_id, status="executing", created_at=_EARLIER,
    )
    before = session_last_activity_at(db, session_id)

    db.execute(
        "UPDATE executions SET completed_at = ?, status = 'succeeded' "
        "WHERE execution_id = ?",
        ("2099-07-01 09:00:00", execution_id),
    )
    db.commit()

    after = session_last_activity_at(db, session_id)
    assert after is not None and before is not None
    assert after > before


def test_an_execution_reachable_by_both_paths_reports_one_instant(db):
    """Duplicate candidates are free: the relation feeds a MAX."""
    project_id, session_id, run_id, action_id, decision_id = _tree(db)
    insert_execution(
        db, action_id=action_id, decision_id=decision_id, project_id=project_id,
        session_id=session_id, run_id=run_id, status="succeeded", created_at=_LATER,
    )

    activity = session_last_activity_at(db, session_id)

    assert activity is not None
    assert activity.strftime("%Y-%m-%d") == "2099-06-01"


def test_the_batched_and_singular_forms_still_agree(db):
    project_id, session_id, run_id, action_id, decision_id = _tree(db)
    insert_execution(
        db, action_id=action_id, decision_id=decision_id,
        project_id=project_id, status="succeeded", created_at=_LATER,
    )

    batched = last_activity_for(db, scope="session_id", scope_ids=[session_id])

    assert batched[session_id] == session_last_activity_at(db, session_id)
    assert last_activity_for(
        db, scope="run_id", scope_ids=[run_id],
    )[run_id] == run_last_activity_at(db, run_id)


def test_the_new_branch_costs_no_extra_statements(db):
    """A branch, not a round trip: the budget is still two statements."""
    project_id, session_id, _run, action_id, decision_id = _tree(db)
    insert_execution(
        db, action_id=action_id, decision_id=decision_id,
        project_id=project_id, status="succeeded", created_at=_LATER,
    )

    _result, log = count_queries(
        db, lambda: last_activity_for(db, scope="session_id", scope_ids=[session_id]),
    )

    assert len(log) == 2, log.summary()


def test_an_unrelated_sessions_execution_is_not_counted(db):
    """Ancestry, not a free-for-all."""
    project_id, session_id, _run, _action, _decision = _tree(db)
    _p2, other_session, _r2, other_action, other_decision = _tree(db)
    before = session_last_activity_at(db, session_id)

    insert_execution(
        db, action_id=other_action, decision_id=other_decision,
        project_id=project_id, status="succeeded", created_at=_LATER,
    )

    assert session_last_activity_at(db, session_id) == before
    assert session_last_activity_at(db, other_session) != before


def test_activity_is_entity_scoped_and_ignores_which_agent_acted(db):
    """The deliberate divergence from the agent-scoped counts.

    The same helper serves the operator detail routes, where filtering by an
    agent would be actively wrong, so a second agent's Execution under a shared
    Session counts as that Session's activity.
    """
    project_id = project_id_for(db, "project-1")
    session_id = insert_session_row(
        db, project_id=project_id, started_at=_EARLIER, owner_agent_id="agent-1",
    )
    foreign_run = insert_run_row(
        db, project_id=project_id, session_id=session_id,
        owner_agent_id="agent-2", created_at=_EARLIER, started_at=_EARLIER,
    )
    foreign_action = insert_action(
        db, project_id=project_id, session_id=session_id, run_id=foreign_run,
        agent_id="agent-2", created_at=_EARLIER,
    )
    foreign_decision = insert_decision(
        db, action_id=foreign_action, project_id=project_id,
        session_id=session_id, run_id=foreign_run, created_at=_EARLIER,
    )
    before = session_last_activity_at(db, session_id)

    insert_execution(
        db, action_id=foreign_action, decision_id=foreign_decision,
        project_id=project_id, status="succeeded", created_at=_LATER,
    )

    after = session_last_activity_at(db, session_id)
    assert after is not None and before is not None
    assert after > before


def test_the_operator_detail_routes_report_the_same_instant(tmp_path):
    """The helper is shared, so the operator surface moves with it.

    This is the reason activity is not agent-filtered: an operator reading a
    Session must see the latest work on it, and would otherwise be told a Session
    was idle while an Execution under it was transitioning.
    """
    # Imported here: this is the one case in the module that needs an app, and
    # hoisting the HTTP stack into a derivation-level test module would drag
    # config into every other test here.
    from tests.approvals_support import ADMIN_KEY  # pylint: disable=import-outside-toplevel
    from voscus.app import create_app  # pylint: disable=import-outside-toplevel
    from voscus.config import Config  # pylint: disable=import-outside-toplevel

    db_path = str(tmp_path / "operator.db")
    seed = connect_db(db_path)
    initialize_db(seed)
    provision_project(seed, project_key="project-1", agent_ids=("agent-1",))
    project_id, session_id, run_id, action_id, decision_id = _tree(seed)
    insert_execution(
        seed, action_id=action_id, decision_id=decision_id,
        project_id=project_id, status="succeeded", created_at=_LATER,
    )
    expected = session_last_activity_at(seed, session_id)
    seed.close()

    class _Cfg(Config):  # pylint: disable=too-few-public-methods
        TESTING = True
        VOSCUS_DB_PATH = db_path
        VOSCUS_POLICY_PATH = "policies/examples.yaml"
        VOSCUS_ADMIN_KEY = ADMIN_KEY
        VOSCUS_OPERATOR_KEYS = {ADMIN_KEY: "operator-alice"}

    client = create_app(_Cfg).test_client()
    headers = {"X-Voscus-Admin-Key": ADMIN_KEY}

    session_body = client.get(
        f"/projects/{project_id}/sessions/{session_id}", headers=headers,
    ).get_json()
    run_body = client.get(
        f"/projects/{project_id}/runs/{run_id}", headers=headers,
    ).get_json()

    assert expected is not None
    assert session_body["last_activity_at"].startswith("2099-06-01")
    assert run_body["last_activity_at"].startswith("2099-06-01")


def test_deriving_activity_still_writes_nothing(db):
    project_id, session_id, _run, action_id, decision_id = _tree(db)
    insert_execution(
        db, action_id=action_id, decision_id=decision_id,
        project_id=project_id, status="succeeded", created_at=_LATER,
    )
    before = db.total_changes

    last_activity_for(db, scope="session_id", scope_ids=[session_id])

    assert db.total_changes == before
