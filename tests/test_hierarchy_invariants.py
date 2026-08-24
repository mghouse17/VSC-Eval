"""Phase 2 hierarchy invariants: complete, consistent, immutable linkage.

An Action is either wholly outside the Session/Run hierarchy or wholly inside
it. Every claim in docs/phase2-scope.md 5.4 / 10.6 is pinned here.

Three enforcement layers are tested separately on purpose, because each catches
what the others structurally cannot:

    CHECK        shape        -- absent or present, never half
    FOREIGN KEYS existence    -- the referenced rows are real
    TRIGGERS     membership   -- the real rows belong to ONE tree
    service      semantics    -- and the caller gets 409, not a raw SQLite error
"""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest

from tests.factories import make_action, make_action_dict, make_policy_set
from tests.hierarchy_support import (
    HIERARCHY_GUARD_TRIGGERS,
    legacy_hierarchy_writes,
)
from tests.test_guarded_operations_routes import FakeFacade
from tests.project_provisioning import provision_for_app, provision_project
from voscus.app import create_app
from voscus.config import Config
from voscus.db import domain_store as ds
from voscus.db.errors import (
    HierarchyIncompleteError,
    HierarchyMismatchError,
    HierarchyReparentError,
)
from voscus.db.lifecycle_service import LifecycleNotFoundError, SessionRunLifecycleService
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db, initialize_db
from voscus.domain_model.project import Project
from voscus.engine.orchestrator import evaluate_action


class HierarchyConfig(Config):
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_OPERATOR_KEYS = {"operator-key": "operator-alice"}
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1", "key-2": "agent-2"}


def _app(*, guarded=False):
    app = create_app(HierarchyConfig)
    provision_for_app(app, project_key="project-1", agent_ids=("agent-1", "agent-2"))
    if guarded:
        # The guarded routes 503 without a facade, which would mask the 409 the
        # parity test is actually about.
        facade = FakeFacade()
        app.config.update(VOSCUS_GUARDED_FILESYSTEM=facade,
                          VOSCUS_GUARDED_SHELL=facade, VOSCUS_GUARDED_GIT=facade)
    return app


def _headers(key="key-1", operation_key="op-1", project="project-1"):
    return {
        "X-Voscus-API-Key": key, "Idempotency-Key": operation_key,
        "X-Voscus-Project-Key": project,
    }


def _tree(conn, *, key, agent="agent-1", suffix=""):
    """Provision a Project and open one Session + Run inside it."""
    provision_project(conn, project_key=key, agent_ids=(agent,))
    lifecycle = SessionRunLifecycleService(conn)
    with conn:
        session, _ = lifecycle.start_session(
            agent_id=agent, project_scope=key, agent_name="agent",
            metadata={}, operation_key=f"{key}{suffix}-session",
        )
        run, _ = lifecycle.start_run(
            session.session_id, agent_id=agent, project_scope=key,
            objective="work", metadata={}, operation_key=f"{key}{suffix}-run",
        )
    return session, run


def _sibling_run(conn, session, *, key, agent="agent-1", suffix="-sibling"):
    """Another Run in the SAME session — needed for a real reparent race."""
    with conn:
        run, _ = SessionRunLifecycleService(conn).start_run(
            session.session_id, agent_id=agent, project_scope=key,
            objective="sibling", metadata={}, operation_key=f"{key}{suffix}-run",
        )
    return run


def _second_session(conn, *, key, agent="agent-1", suffix="-two"):
    """Another Session in the SAME project — a mismatch needs both ids to be
    authorized under one project, otherwise the miss is non-disclosing."""
    lifecycle = SessionRunLifecycleService(conn)
    with conn:
        session, _ = lifecycle.start_session(
            agent_id=agent, project_scope=key, agent_name="agent",
            metadata={}, operation_key=f"{key}{suffix}-session",
        )
        run, _ = lifecycle.start_run(
            session.session_id, agent_id=agent, project_scope=key,
            objective="second", metadata={}, operation_key=f"{key}{suffix}-run",
        )
    return session, run


def _action_and_decision(db, *, agent="agent-1", request_id="seed"):
    action = make_action(id=uuid4(), agent_id=agent)
    evaluation = evaluate_action(action=action, policy_set=make_policy_set())
    action_id, decision_id, _ = db.persist_evaluation(action, evaluation, request_id)
    return action_id, decision_id


@pytest.fixture(name="env")
def _env(tmp_path):
    conn = connect_db(str(tmp_path / "hierarchy.db"))
    initialize_db(conn)
    yield conn
    conn.close()


def _hierarchy_of(conn, table, id_column, row_id):
    row = conn.execute(
        f"SELECT project_id, session_id, run_id FROM {table} "  # nosec B608 - fixed names
        f"WHERE {id_column} = ?",
        (row_id,),
    ).fetchone()
    return (row["project_id"], row["session_id"], row["run_id"])


# --- shape: the primitive and the CHECK, independently ----------------------


@pytest.mark.parametrize("project,session,run", [
    (True, True, False), (True, False, True), (False, True, True),
    (True, False, False), (False, True, False), (False, False, True),
])
def test_primitive_refuses_every_partial_shape(env, project, session, run):
    """Six of the eight combinations are partial; all are refused."""
    db = DatabaseService(env)
    real_session, real_run = _tree(env, key="shape")
    action_id, _ = _action_and_decision(db)
    with pytest.raises(HierarchyIncompleteError):
        with env:
            ds.link_action_hierarchy(
                env, action_id,
                project_id=real_session.project_id if project else None,
                session_id=real_session.session_id if session else None,
                run_id=real_run.run_id if run else None,
            )
    assert _hierarchy_of(env, "actions", "action_id", action_id) == (None, None, None)


def test_the_two_legal_shapes_are_accepted(env):
    db = DatabaseService(env)
    session, run = _tree(env, key="legal")
    standalone, _ = _action_and_decision(db, request_id="standalone")
    linked, _ = _action_and_decision(db, request_id="linked")

    # (NULL, NULL, NULL): a no-op that leaves the row standalone.
    with env:
        assert ds.link_action_hierarchy(
            env, standalone, project_id=None, session_id=None, run_id=None,
        ) is False
    assert _hierarchy_of(env, "actions", "action_id", standalone) == (None, None, None)

    with env:
        assert ds.link_action_hierarchy(
            env, linked, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        ) is True
    assert _hierarchy_of(env, "actions", "action_id", linked) == (
        session.project_id, session.session_id, run.run_id
    )


def test_the_check_constraint_refuses_partial_shapes_by_itself(env):
    """Independent of the primitive: direct SQL cannot write a half shape.

    Proven with the triggers dropped, so only the CHECK can be the thing that
    refuses — otherwise a passing test would not say which layer worked.
    """
    db = DatabaseService(env)
    session, _run = _tree(env, key="checkonly")
    action_id, _ = _action_and_decision(db)
    guards = [
        r["name"] for r in env.execute(
            "SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE '%hierarchy%'"
        ).fetchall()
    ]
    for name in guards:
        env.execute(f"DROP TRIGGER {name}")
    with pytest.raises(sqlite3.IntegrityError):
        with env:
            env.execute(
                "UPDATE actions SET project_id = ?, session_id = ? WHERE action_id = ?",
                (session.project_id, session.session_id, action_id),
            )


# --- existence: the foreign keys --------------------------------------------


def test_foreign_keys_refuse_a_well_shaped_but_fictional_hierarchy(env):
    """The shape CHECK alone would accept three invented UUIDs.

    The membership triggers happen to reject this too, which would let the test
    pass with the foreign keys removed entirely — so they are dropped first and
    only the FKs are left to refuse. A layered defense needs each layer proven
    on its own, or a silently missing one is indistinguishable from a present
    one. (Mutation testing found exactly that in the first version of this
    test.)
    """
    db = DatabaseService(env)
    action_id, _ = _action_and_decision(db)
    for name in HIERARCHY_GUARD_TRIGGERS:
        env.execute(f"DROP TRIGGER IF EXISTS {name}")
    ghost = str(uuid4())
    with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
        with env:
            env.execute(
                "UPDATE actions SET project_id = ?, session_id = ?, run_id = ? "
                "WHERE action_id = ?",
                (ghost, ghost, ghost, action_id),
            )


# --- membership: the cross-table triggers -----------------------------------


def test_triggers_refuse_a_run_from_another_session(env):
    """Every id real, every FK satisfied, the membership a lie."""
    db = DatabaseService(env)
    session_a, _run_a = _tree(env, key="tree-a")
    _session_b, run_b = _tree(env, key="tree-b", suffix="-b")
    action_id, _ = _action_and_decision(db)
    with pytest.raises(sqlite3.IntegrityError, match="one project, session and run"):
        with env:
            env.execute(
                "UPDATE actions SET project_id = ?, session_id = ?, run_id = ? "
                "WHERE action_id = ?",
                (session_a.project_id, session_a.session_id, run_b.run_id, action_id),
            )
    assert _hierarchy_of(env, "actions", "action_id", action_id) == (None, None, None)


def test_triggers_refuse_a_session_from_another_project(env):
    db = DatabaseService(env)
    session_a, run_a = _tree(env, key="proj-a")
    other = Project(name="unrelated")
    with env:
        ds.insert_project(env, other)
    action_id, _ = _action_and_decision(db)
    with pytest.raises(sqlite3.IntegrityError, match="one project, session and run"):
        with env:
            env.execute(
                "UPDATE actions SET project_id = ?, session_id = ?, run_id = ? "
                "WHERE action_id = ?",
                (other.project_id, session_a.session_id, run_a.run_id, action_id),
            )


def test_triggers_refuse_a_decision_disagreeing_with_its_action(env):
    """The Action's persisted hierarchy is authoritative."""
    db = DatabaseService(env)
    session_a, run_a = _tree(env, key="dec-a")
    session_b, run_b = _tree(env, key="dec-b", suffix="-b")
    action_id, decision_id = _action_and_decision(db)
    with env:
        ds.link_action_hierarchy(
            env, action_id, project_id=session_a.project_id,
            session_id=session_a.session_id, run_id=run_a.run_id,
        )
    with pytest.raises(sqlite3.IntegrityError, match="match its action"):
        with env:
            env.execute(
                "UPDATE decisions SET project_id = ?, session_id = ?, run_id = ? "
                "WHERE decision_id = ?",
                (session_b.project_id, session_b.session_id, run_b.run_id, decision_id),
            )


def test_an_unlinked_decision_under_a_linked_action_stays_legal(env):
    """Deliberate asymmetry: an unlinked Decision claims nothing.

    A naive "Decision must equal its Action" rule would forbid this and break
    an existing tested state (test_domain_model_db.py's relationship test).
    """
    db = DatabaseService(env)
    session, run = _tree(env, key="asym")
    action_id, decision_id = _action_and_decision(db)
    with env:
        ds.link_action_hierarchy(
            env, action_id, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        )
    assert _hierarchy_of(env, "decisions", "decision_id", decision_id) == (None, None, None)
    # And a later unrelated update to that decision is still permitted.
    with env:
        env.execute(
            "UPDATE decisions SET policy_version = 'v2' WHERE decision_id = ?",
            (decision_id,),
        )


# --- immutability: write-once, with idempotent same-link replay -------------


def test_action_linkage_is_write_once(env):
    db = DatabaseService(env)
    session_a, run_a = _tree(env, key="imm-a")
    session_b, run_b = _tree(env, key="imm-b", suffix="-b")
    _session_a2, run_a2 = _tree(env, key="imm-a", suffix="-second")
    action_id, _ = _action_and_decision(db)
    original = (session_a.project_id, session_a.session_id, run_a.run_id)
    with env:
        ds.link_action_hierarchy(
            env, action_id, project_id=original[0],
            session_id=original[1], run_id=original[2],
        )

    # The identical linkage is an idempotent no-op, not a conflict.
    with env:
        assert ds.link_action_hierarchy(
            env, action_id, project_id=original[0],
            session_id=original[1], run_id=original[2],
        ) is False

    # Every genuine change is refused, and the row never moves.
    for attempt in (
        (session_a.project_id, session_a.session_id, run_a2.run_id),   # same session, other run
        (session_b.project_id, session_b.session_id, run_b.run_id),    # entirely other tree
    ):
        with pytest.raises(HierarchyReparentError):
            with env:
                ds.link_action_hierarchy(
                    env, action_id, project_id=attempt[0],
                    session_id=attempt[1], run_id=attempt[2],
                )
        assert _hierarchy_of(env, "actions", "action_id", action_id) == original

    # Unlinking is refused too — by the trigger, since (None, None, None) is a
    # legal SHAPE and the primitive treats it as "nothing to do".
    with pytest.raises(sqlite3.IntegrityError, match="immutable once linked"):
        with env:
            env.execute(
                "UPDATE actions SET project_id = NULL, session_id = NULL, "
                "run_id = NULL WHERE action_id = ?",
                (action_id,),
            )
    assert _hierarchy_of(env, "actions", "action_id", action_id) == original


def test_decision_linkage_is_write_once(env):
    db = DatabaseService(env)
    session, run = _tree(env, key="dimm")
    session_b, run_b = _tree(env, key="dimm-b", suffix="-b")
    action_id, decision_id = _action_and_decision(db)
    original = (session.project_id, session.session_id, run.run_id)
    with env:
        ds.link_action_hierarchy(
            env, action_id, project_id=original[0],
            session_id=original[1], run_id=original[2],
        )
        ds.link_decision_hierarchy(
            env, decision_id, project_id=original[0],
            session_id=original[1], run_id=original[2],
        )
    with env:
        assert ds.link_decision_hierarchy(
            env, decision_id, project_id=original[0],
            session_id=original[1], run_id=original[2],
        ) is False

    # A different tree is refused as a MISMATCH before reparenting is reached:
    # the action is authoritative and it disagrees.
    with pytest.raises(HierarchyMismatchError):
        with env:
            ds.link_decision_hierarchy(
                env, decision_id, project_id=session_b.project_id,
                session_id=session_b.session_id, run_id=run_b.run_id,
            )
    assert _hierarchy_of(env, "decisions", "decision_id", decision_id) == original


def test_a_linked_decision_cannot_move_to_another_action_in_the_same_run(env):
    db = DatabaseService(env)
    session, run = _tree(env, key="decision-parent")
    action_a, decision_id = _action_and_decision(db, request_id="parent-a")
    action_b, _ = _action_and_decision(db, request_id="parent-b")
    with env:
        for action_id in (action_a, action_b):
            ds.link_action_hierarchy(
                env, action_id, project_id=session.project_id,
                session_id=session.session_id, run_id=run.run_id,
            )
        ds.link_decision_hierarchy(
            env, decision_id, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        )

    with pytest.raises(sqlite3.IntegrityError, match="action is immutable"):
        with env:
            env.execute(
                "UPDATE decisions SET action_id = ? WHERE decision_id = ?",
                (action_b, decision_id),
            )
    assert env.execute(
        "SELECT action_id FROM decisions WHERE decision_id = ?", (decision_id,),
    ).fetchone()[0] == action_a


def test_a_decision_cannot_claim_a_hierarchy_its_action_lacks(env):
    db = DatabaseService(env)
    session, run = _tree(env, key="authoritative")
    _action_id, decision_id = _action_and_decision(db)
    # The action stays unlinked; the decision may not invent a hierarchy.
    with pytest.raises(HierarchyMismatchError):
        with env:
            ds.link_decision_hierarchy(
                env, decision_id, project_id=session.project_id,
                session_id=session.session_id, run_id=run.run_id,
            )
    assert _hierarchy_of(env, "decisions", "decision_id", decision_id) == (None, None, None)


# --- Session and Run parentage ----------------------------------------------


def test_session_project_is_immutable(env):
    session, _run = _tree(env, key="sess-imm")
    other = Project(name="elsewhere")
    with env:
        ds.insert_project(env, other)
    with pytest.raises(sqlite3.IntegrityError, match="session's project is immutable"):
        with env:
            env.execute(
                "UPDATE sessions SET project_id = ? WHERE session_id = ?",
                (other.project_id, session.session_id),
            )


@pytest.mark.parametrize("table,id_column", [
    ("sessions", "session_id"),
    ("runs", "run_id"),
])
@pytest.mark.parametrize("column,value", [
    ("owner_agent_id", "agent-2"),
    ("project_scope", "other-key"),
])
def test_api_ownership_is_immutable_once_assigned(
    env, table, id_column, column, value,
):
    session, run = _tree(env, key="owner-immutable")
    row_id = session.session_id if table == "sessions" else run.run_id
    before = env.execute(
        f"SELECT owner_agent_id, project_scope FROM {table} WHERE {id_column} = ?",  # nosec B608
        (row_id,),
    ).fetchone()
    with pytest.raises(sqlite3.IntegrityError, match="API owner and project key"):
        with env:
            env.execute(
                f"UPDATE {table} SET {column} = ? WHERE {id_column} = ?",  # nosec B608
                (value, row_id),
            )
    after = env.execute(
        f"SELECT owner_agent_id, project_scope FROM {table} WHERE {id_column} = ?",  # nosec B608
        (row_id,),
    ).fetchone()
    assert tuple(after) == tuple(before)


def test_run_parentage_is_immutable(env):
    session, run = _tree(env, key="run-imm")
    other_session, _other_run = _tree(env, key="run-imm-b", suffix="-b")
    for column, value in (
        ("session_id", other_session.session_id),
        ("project_id", other_session.project_id),
    ):
        with pytest.raises(sqlite3.IntegrityError, match="run's project and session"):
            with env:
                env.execute(
                    f"UPDATE runs SET {column} = ? WHERE run_id = ?",  # nosec B608
                    (value, run.run_id),
                )


def test_run_lifecycle_updates_are_still_permitted(env):
    """Immutability covers identity, not state: completing a run must work."""
    session, run = _tree(env, key="run-state")
    lifecycle = SessionRunLifecycleService(env)
    from voscus.domain_model.enums import RunStatus

    completed, _objective, _summary = lifecycle.complete_run(
        run.run_id, agent_id="agent-1", project_scope="run-state",
        status=RunStatus.SUCCEEDED, summary="done", operation_key="run-state-done",
    )
    assert completed.status is RunStatus.SUCCEEDED
    assert completed.session_id == session.session_id


# --- service semantics: authorization first, then shape ---------------------


def test_resolve_hierarchy_refuses_half_linked_input(env):
    _session, run = _tree(env, key="half")
    lifecycle = SessionRunLifecycleService(env)
    session, _ = _tree(env, key="half2", suffix="-2")[0], None
    for kwargs in (
        {"session_id": session.session_id, "run_id": None},
        {"session_id": None, "run_id": run.run_id},
    ):
        with pytest.raises(HierarchyIncompleteError):
            lifecycle.resolve_hierarchy(
                agent_id="agent-1", project_scope="half2", require_active=True, **kwargs,
            )


def test_unauthorized_ids_stay_non_disclosing_while_owned_mismatch_is_named(env):
    """The D3 boundary, asserted from both sides.

    An id the caller may not see must not be distinguishable from one that does
    not exist. Once the caller is authorized for BOTH ids, naming the mismatch
    reveals nothing they were not already entitled to.
    """
    session_a, _run_a = _tree(env, key="owned-a")
    # Same project, so the caller is authorized for BOTH ids; only the
    # membership is wrong. A run from ANOTHER project would (correctly) be a
    # non-disclosing miss instead, which is the other half of this test.
    _session_b, run_b = _second_session(env, key="owned-a")
    foreign_session, foreign_run = _tree(env, key="foreign", agent="agent-2", suffix="-f")
    lifecycle = SessionRunLifecycleService(env)

    with pytest.raises(HierarchyMismatchError):
        lifecycle.resolve_hierarchy(
            agent_id="agent-1", project_scope="owned-a",
            session_id=session_a.session_id, run_id=run_b.run_id, require_active=True,
        )

    # Not authorized -> indistinguishable from absent.
    with pytest.raises(LifecycleNotFoundError):
        lifecycle.resolve_hierarchy(
            agent_id="agent-1", project_scope="owned-a",
            session_id=foreign_session.session_id, run_id=foreign_run.run_id,
            require_active=True,
        )


# --- HTTP: the shapes a caller can actually express -------------------------


def _start_session_and_run(client):
    session = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers=_headers(operation_key="h-session"),
    ).get_json()
    run = client.post(
        f"/sessions/{session['session_id']}/runs", json={"objective": "work"},
        headers=_headers(operation_key="h-run"),
    ).get_json()
    return session, run


def test_route_accepts_standalone_and_fully_linked_only():
    app = _app()
    client = app.test_client()
    session, run = _start_session_and_run(client)

    standalone = client.post(
        "/decisions", json={"action": make_action_dict(agent_id="agent-1")},
        headers=_headers(operation_key="standalone"),
    )
    assert standalone.status_code == 200

    linked = client.post(
        "/decisions",
        json={"action": make_action_dict(agent_id="agent-1"),
              "session_id": session["session_id"], "run_id": run["run_id"]},
        headers=_headers(operation_key="linked"),
    )
    assert linked.status_code == 200

    for name, body in (
        ("session only", {"session_id": session["session_id"]}),
        ("run only", {"run_id": run["run_id"]}),
    ):
        response = client.post(
            "/decisions",
            json={"action": make_action_dict(agent_id="agent-1"), **body},
            headers=_headers(operation_key=f"partial-{name}"),
        )
        assert response.status_code == 409, name
        assert response.get_json()["error"]["code"] == "incomplete_hierarchy", name


def test_every_linking_route_answers_alike_for_a_half_linked_request():
    """The pre-Phase-2 mapping disagreed: 400 here, 409 there."""
    app = _app(guarded=True)
    client = app.test_client()
    session, _run = _start_session_and_run(client)
    body = {"session_id": session["session_id"]}

    decisions = client.post(
        "/decisions", json={"action": make_action_dict(agent_id="agent-1"), **body},
        headers=_headers(operation_key="d-partial"),
    )
    guarded = client.post(
        "/filesystem/operations",
        json={"operation": {"operation": "read_file", "path": "x.txt"}, **body},
        headers=_headers(operation_key="g-partial"),
    )
    for response in (decisions, guarded):
        assert response.status_code == 409
        assert response.get_json()["error"]["code"] == "incomplete_hierarchy"


def test_route_reports_a_mismatch_as_409_not_a_raw_constraint_error():
    app = _app()
    client = app.test_client()
    session, _run = _start_session_and_run(client)
    other_session = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers=_headers(operation_key="other-session"),
    ).get_json()
    other_run = client.post(
        f"/sessions/{other_session['session_id']}/runs", json={"objective": "other"},
        headers=_headers(operation_key="other-run"),
    ).get_json()

    response = client.post(
        "/decisions",
        json={"action": make_action_dict(agent_id="agent-1"),
              "session_id": session["session_id"], "run_id": other_run["run_id"]},
        headers=_headers(operation_key="mismatch"),
    )
    assert response.status_code == 409
    assert response.get_json()["error"]["code"] == "hierarchy_mismatch"
    assert "IntegrityError" not in str(response.get_json())
    assert "CHECK" not in str(response.get_json())


def test_a_rejected_request_persists_no_action():
    app = _app()
    client = app.test_client()
    session, _run = _start_session_and_run(client)
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    before = conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0]
    client.post(
        "/decisions",
        json={"action": make_action_dict(agent_id="agent-1"),
              "session_id": session["session_id"]},
        headers=_headers(operation_key="no-persist"),
    )
    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == before


# --- audit ------------------------------------------------------------------


def test_rejection_is_audited_with_a_machine_readable_reason(env):
    db = DatabaseService(env)
    session_a, run_a = _tree(env, key="aud-a")
    session_b, run_b = _tree(env, key="aud-b", suffix="-b")
    action_id, _ = _action_and_decision(db)
    with env:
        ds.link_action_hierarchy(
            env, action_id, project_id=session_a.project_id,
            session_id=session_a.session_id, run_id=run_a.run_id,
        )
    with pytest.raises(HierarchyReparentError) as caught:
        with env:
            ds.link_action_hierarchy(
                env, action_id, project_id=session_b.project_id,
                session_id=session_b.session_id, run_id=run_b.run_id,
            )
    # Appended AFTER the failed scope, which is what lets it commit at all.
    ds.audit_hierarchy_rejection(
        env, reason=caught.value.code, action_id=action_id,
        attempted=(session_b.project_id, session_b.session_id, run_b.run_id),
    )
    row = env.execute(
        "SELECT action_id, metadata_json FROM audit_log "
        "WHERE event_type = 'hierarchy_link_rejected'"
    ).fetchone()
    assert row is not None
    assert row["action_id"] == action_id
    assert "hierarchy_reparenting_conflict" in row["metadata_json"]


def test_successful_linkage_emits_no_audit_event(env):
    """No success event: the row itself is the authoritative record, and it is
    committed with action_recorded. Adding one would duplicate state."""
    db = DatabaseService(env)
    session, run = _tree(env, key="no-success-event")
    action_id, _ = _action_and_decision(db)
    with env:
        ds.link_action_hierarchy(
            env, action_id, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        )
    assert env.execute(
        "SELECT COUNT(*) FROM audit_log WHERE event_type = 'hierarchy_link_rejected'"
    ).fetchone()[0] == 0


def test_rejection_evidence_survives_the_rollback_it_documents(env):
    """The D8 ordering rule.

    A rejection changes no current state, so the audit row is its only trace.
    Appending it inside the doomed transaction would destroy exactly that. The
    trap is subtle: within an owned scope append_audit_event JOINS the owner via
    txn.py's ContextVar rather than committing, so it would roll back silently.
    """
    from voscus.db.txn import owned_transaction

    db = DatabaseService(env)
    session_a, run_a = _tree(env, key="order-a")
    session_b, run_b = _tree(env, key="order-b", suffix="-b")
    action_id, _ = _action_and_decision(db)
    with env:
        ds.link_action_hierarchy(
            env, action_id, project_id=session_a.project_id,
            session_id=session_a.session_id, run_id=run_a.run_id,
        )
    original = _hierarchy_of(env, "actions", "action_id", action_id)

    reason = None
    try:
        with owned_transaction(env):
            env.execute("BEGIN IMMEDIATE")
            ds.link_action_hierarchy(
                env, action_id, project_id=session_b.project_id,
                session_id=session_b.session_id, run_id=run_b.run_id,
            )
    except HierarchyReparentError as exc:
        reason = exc.code
    assert reason == "hierarchy_reparenting_conflict"

    # Outside the rolled-back scope, so this commits on its own.
    ds.audit_hierarchy_rejection(env, reason=reason, action_id=action_id)

    # Rolling back now must NOT take the evidence: if the append had joined an
    # enclosing transaction instead of committing, this is where it vanishes.
    # Reading it back on the same connection is not enough — an uncommitted row
    # is visible to its own writer, so the assertion would pass either way.
    env.rollback()

    assert _hierarchy_of(env, "actions", "action_id", action_id) == original
    assert env.execute(
        "SELECT COUNT(*) FROM audit_log WHERE event_type = 'hierarchy_link_rejected'"
    ).fetchone()[0] == 1


# --- concurrency ------------------------------------------------------------


def test_two_conflicting_first_links_produce_exactly_one_winner(tmp_path):
    """Never last-write-wins: the guarded UPDATE decides, not arrival order."""
    db_path = str(tmp_path / "race.db")
    seed = connect_db(db_path)
    initialize_db(seed)
    db = DatabaseService(seed)
    session, run_a = _tree(seed, key="race")
    # Both runs under the SAME session: each candidate linkage is individually
    # valid, so the race is decided by the write guard rather than by a
    # membership trigger rejecting one of them for an unrelated reason.
    run_b = _sibling_run(seed, session, key="race")
    action_id, _ = _action_and_decision(db)
    seed.commit()
    seed.close()

    def link(run_id):
        conn = connect_db(db_path)
        try:
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                ds.link_action_hierarchy(
                    conn, action_id, project_id=session.project_id,
                    session_id=session.session_id, run_id=run_id,
                )
            return ("ok", run_id)
        except HierarchyReparentError:
            return ("conflict", run_id)
        finally:
            conn.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(link, [run_a.run_id, run_b.run_id]))

    winners = [r for kind, r in results if kind == "ok"]
    assert len(winners) == 1, results
    verify = connect_db(db_path)
    try:
        assert _hierarchy_of(verify, "actions", "action_id", action_id) == (
            session.project_id, session.session_id, winners[0]
        )
    finally:
        verify.close()


def test_concurrent_identical_links_both_succeed_with_one_persisted_state(tmp_path):
    db_path = str(tmp_path / "replay.db")
    seed = connect_db(db_path)
    initialize_db(seed)
    db = DatabaseService(seed)
    session, run = _tree(seed, key="replay")
    action_id, _ = _action_and_decision(db)
    seed.commit()
    seed.close()

    def link(_i):
        conn = connect_db(db_path)
        try:
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                return ds.link_action_hierarchy(
                    conn, action_id, project_id=session.project_id,
                    session_id=session.session_id, run_id=run.run_id,
                )
        finally:
            conn.close()

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(link, range(4)))

    # Exactly one call did the write; the rest were idempotent no-ops.
    assert sum(1 for linked in results if linked) == 1, results
    verify = connect_db(db_path)
    try:
        assert _hierarchy_of(verify, "actions", "action_id", action_id) == (
            session.project_id, session.session_id, run.run_id
        )
    finally:
        verify.close()


# --- legacy compatibility ---------------------------------------------------


def test_phase_one_standalone_actions_are_untouched(env):
    """Unlinked stays unlinked, and nothing forces it into a synthetic tree."""
    db = DatabaseService(env)
    action_id, decision_id = _action_and_decision(db, request_id="phase-1")
    assert _hierarchy_of(env, "actions", "action_id", action_id) == (None, None, None)
    assert _hierarchy_of(env, "decisions", "decision_id", decision_id) == (None, None, None)
    # And it remains updatable in every non-hierarchy respect.
    with env:
        env.execute(
            "UPDATE decisions SET policy_version = 'v9' WHERE decision_id = ?",
            (decision_id,),
        )


def test_a_standalone_decision_creates_no_lifecycle_records():
    """L6: a Phase 1 caller that supplies no lifecycle context stays standalone.

    ``test_phase_one_standalone_actions_are_untouched`` proves the persisted
    shape through the service; this proves the *public route* still accepts the
    Phase 1 request and, critically, that nothing synthesizes a hierarchy to put
    the record in. Auto-upgrading a legacy Action into a fabricated
    Project/Session/Run would leave every linkage assertion in this file green
    while inventing governance history that never happened.

    The session/run counts are the load-bearing half. The 409 contracts for the
    half-linked shapes are pinned by
    ``test_route_accepts_standalone_and_fully_linked_only`` and are not repeated
    here.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection

    def counts():
        return {
            table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in ("projects", "sessions", "runs")
        }

    before = counts()
    response = client.post(
        "/decisions", json={"action": make_action_dict(agent_id="agent-1")},
        headers=_headers(operation_key="legacy-standalone"),
    )
    assert response.status_code == 200, response.get_json()
    body = response.get_json()

    assert _hierarchy_of(conn, "actions", "action_id", body["action_id"]) == (
        None, None, None,
    )
    assert _hierarchy_of(conn, "decisions", "decision_id", body["decision_id"]) == (
        None, None, None,
    )
    assert counts() == before, (
        "a standalone Decision must not synthesize Project/Session/Run records"
    )

    # And it reads back through the supported Phase 1 reader, not merely as a row.
    action = ds.load_canonical_action(conn, body["action_id"])
    assert action is not None and action.session_id is None
    assert action.initiated_by is None


def test_legacy_corruption_can_still_be_simulated_for_read_side_tests(env):
    """The escape hatch tests depend on is real, and scoped.

    Guards are restored on exit, so a test cannot leave them off for the next
    one.
    """
    db = DatabaseService(env)
    session, _run = _tree(env, key="legacy-sim")
    action_id, _ = _action_and_decision(db)
    with legacy_hierarchy_writes(env):
        with env:
            env.execute(
                "UPDATE actions SET project_id = ?, session_id = ? WHERE action_id = ?",
                (session.project_id, session.session_id, action_id),
            )
    assert _hierarchy_of(env, "actions", "action_id", action_id)[2] is None
    # Guards are back.
    other, _ = _action_and_decision(env if False else db, request_id="after")
    with pytest.raises(sqlite3.IntegrityError):
        with env:
            env.execute(
                "UPDATE actions SET project_id = ?, session_id = ? WHERE action_id = ?",
                (session.project_id, session.session_id, other),
            )


# --- atomicity: what licenses having no success-side audit event ------------


def test_a_failure_during_linkage_rolls_back_the_action_entirely(monkeypatch):
    """No committed state may have creation evidence but no hierarchy (D9).

    Omitting a success-side linkage event is only sound if that state is
    unreachable. Before this work two of the three creation paths committed
    persist_evaluation first and linked afterwards, so a crash in between left
    exactly that: a durable, audited, permanently unlinked Action which nothing
    could detect or repair.

    Fault is injected at the linkage step, the last thing inside the boundary,
    so a boundary that does not span persistence shows up immediately.
    """
    app = _app()
    client = app.test_client()
    session, run = _start_session_and_run(client)
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    actions_before = conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0]
    audit_before = conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE event_type = 'action_recorded'"
    ).fetchone()[0]

    def boom(*_args, **_kwargs):
        raise RuntimeError("injected linkage failure")

    monkeypatch.setattr("voscus.db.domain_store.link_action_hierarchy", boom)
    response = client.post(
        "/decisions",
        json={"action": make_action_dict(agent_id="agent-1"),
              "session_id": session["session_id"], "run_id": run["run_id"]},
        headers=_headers(operation_key="atomic-fault"),
    )
    assert response.status_code == 503

    # The Action, the Decision and their creation evidence all rolled back
    # together. A surviving action_recorded here would be the exact state the
    # missing success event was supposed to make detectable.
    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == actions_before
    assert conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE event_type = 'action_recorded'"
    ).fetchone()[0] == audit_before


def test_no_committed_action_is_ever_linked_only_partway(env):
    """The invariant restated as a query, so a regression anywhere shows here.

    Whatever path wrote them, no persisted Action or Decision may hold a
    partial hierarchy. This is the assertion an operator would run against a
    production database.
    """
    db = DatabaseService(env)
    session, run = _tree(env, key="sweep")
    standalone, _ = _action_and_decision(db, request_id="a")
    linked, linked_decision = _action_and_decision(db, request_id="b")
    with env:
        ds.link_action_hierarchy(
            env, linked, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        )
        ds.link_decision_hierarchy(
            env, linked_decision, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        )
    for table in ("actions", "decisions"):
        partial = env.execute(
            f"""SELECT COUNT(*) FROM {table} WHERE NOT (
                    (project_id IS NULL AND session_id IS NULL AND run_id IS NULL)
                 OR (project_id IS NOT NULL AND session_id IS NOT NULL
                     AND run_id IS NOT NULL))"""  # nosec B608 - fixed names
        ).fetchone()[0]
        assert partial == 0, table
    assert standalone
