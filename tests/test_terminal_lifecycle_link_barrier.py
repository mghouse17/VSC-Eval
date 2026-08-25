"""A closed Session or Run accepts no new Actions -- at every writer.

The barrier already existed as a route-level ``resolve_hierarchy(require_active
=True)`` check. That is enough only where the check and the linking write share
one transaction, which is true of ``/decisions`` and false of the guarded and
gateway paths: those validate in the route and link later, inside the runtime's
or the gateway service's own transaction. Between the two, a Session can end.

So the assertion moved into ``domain_store._link_hierarchy`` -- the one function
every writer must pass through -- as a predicate inside the guarded UPDATE.

Testing that through a terminal Session alone would prove nothing: the
pre-dispatch check refuses first, so the test would pass even with the
primitive's guard deleted. The cases below therefore split the claim in two.

**Does the guard fire, and does it classify correctly?** Asserted directly
against the primitive, including the cases an ``EXISTS`` failure can have other
than "terminal" -- a missing parent, a cross-tree id -- because an UPDATE whose
WHERE fails never reaches migration 033's triggers, so nothing else names them.

**Does the refusal reach the caller as a 409?** Asserted at each route. Neither
error class extends ``ValueError``, so before they were added to the routes'
except tuples they escaped to app.py's catch-all and became 500. The
``/decisions`` case drives this through a simulated race; the guarded routes
raise from the facade boundary, since standing up the whole runtime would be
testing the runtime rather than the wiring.
"""

from __future__ import annotations

import ast
from pathlib import Path
from uuid import uuid4

import pytest

from tests.factories import make_action_dict, make_action, make_policy_set
from tests.hierarchy_support import legacy_hierarchy_writes
from tests.project_provisioning import provision_for_app, provision_project
from voscus.app import create_app
from voscus.config import Config
from voscus.db import domain_store
from voscus.db.errors import (
    HierarchyMismatchError,
    HierarchyReparentError,
    TerminalLifecycleLinkError,
)
from voscus.db.lifecycle_service import SessionRunLifecycleService
from voscus.db.service import DatabaseService
from voscus.db.store import DatabaseError, connect_db, initialize_db
from voscus.domain_model.enums import RunStatus, SessionStatus
from voscus.engine.orchestrator import evaluate_action


class BarrierConfig(Config):
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1"}


class _RaisingFacade:
    """A guarded facade whose every operation raises ``error``.

    The guarded routes call their facade, which drives ``AgentRuntime``, which
    is where linkage -- and therefore the barrier -- actually lives. Standing up
    that whole stack to observe one status code would test the runtime, not the
    wiring these cases are about, so the error is raised from the facade
    boundary instead: the same exception, arriving inside the same ``try``.

    What this pins is exactly the part that was broken -- whether the route's
    except tuple catches the exception at all. It does not re-prove that the
    guard fires; the primitive-level tests above do that.
    """

    def __init__(self, error):
        self._error = error

    def _raise(self, *_args, **_kwargs):
        raise self._error

    read = write = delete = move = _raise
    run = _raise
    commit = stage = branch = checkout = _raise


def _app():
    app = create_app(BarrierConfig)
    provision_for_app(app, project_key="proj", agent_ids=("agent-1",))
    return app


def _headers(operation_key: str):
    return {
        "X-Voscus-API-Key": "key-1",
        "X-Voscus-Project-Key": "proj",
        "Idempotency-Key": operation_key,
    }


def _open_tree(client):
    session = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers("tree-session"),
    ).get_json()
    run = client.post(
        f"/sessions/{session['session_id']}/runs", json={"objective": "work"},
        headers=_headers("tree-run"),
    ).get_json()
    return session, run


def _close_after_validation(monkeypatch, close):
    """Let the pre-dispatch lifecycle check pass, then close the lifecycle.

    This is the TOCTOU window made deterministic. ``require_active`` is forced
    to False so the route's own check cannot refuse, then ``close`` runs -- so
    by the time linkage executes the Session or Run is terminal and only the
    primitive's guard stands between the request and a linked Action under
    closed history.
    """
    original = SessionRunLifecycleService.resolve_hierarchy
    state = {"closed": False}

    def patched(self, *, agent_id, project_scope, session_id, run_id, require_active):
        result = original(
            self, agent_id=agent_id, project_scope=project_scope,
            session_id=session_id, run_id=run_id, require_active=False,
        )
        if not state["closed"]:
            state["closed"] = True
            close()
        return result

    monkeypatch.setattr(SessionRunLifecycleService, "resolve_hierarchy", patched)


def _closer(conn, *, session_id=None, run_id=None):
    def close():
        with conn:
            if session_id is not None:
                conn.execute(
                    "UPDATE sessions SET status = 'completed', ended_at = started_at "
                    "WHERE session_id = ?", (session_id,),
                )
            if run_id is not None:
                conn.execute(
                    "UPDATE runs SET status = 'succeeded', completed_at = started_at "
                    "WHERE run_id = ?", (run_id,),
                )
    return close


# --- the primitive ----------------------------------------------------------


@pytest.fixture(name="env")
def _env(tmp_path):
    conn = connect_db(str(tmp_path / "barrier.db"))
    initialize_db(conn)
    yield conn
    conn.close()


def _tree(conn, *, key="tree"):
    provision_project(conn, project_key=key, agent_ids=("agent-1",))
    lifecycle = SessionRunLifecycleService(conn)
    session, _ = lifecycle.start_session(
        agent_id="agent-1", project_scope=key, agent_name="agent",
        metadata={}, operation_key=f"{key}-session",
    )
    run, _ = lifecycle.start_run(
        session.session_id, agent_id="agent-1", project_scope=key,
        objective="work", metadata={}, operation_key=f"{key}-run",
    )
    conn.commit()
    return session, run


def _action(conn, *, request_id="seed"):
    action = make_action(id=uuid4(), agent_id="agent-1")
    evaluation = evaluate_action(action=action, policy_set=make_policy_set())
    action_id, decision_id, _ = DatabaseService(conn).persist_evaluation(
        action, evaluation, request_id,
    )
    return action_id, decision_id


def test_a_terminal_session_refuses_a_new_link(env):
    session, run = _tree(env)
    action_id, _ = _action(env)
    with env:
        env.execute(
            "UPDATE sessions SET status = 'completed', ended_at = started_at "
            "WHERE session_id = ?", (session.session_id,),
        )
    with pytest.raises(TerminalLifecycleLinkError, match="not active"):
        with env:
            domain_store.link_action_hierarchy(
                env, action_id, project_id=session.project_id,
                session_id=session.session_id, run_id=run.run_id,
            )


def test_a_terminal_run_refuses_a_new_link(env):
    """The half a Session-only guard would have missed.

    ``resolve_hierarchy`` checks Session ACTIVE *and* Run RUNNING. Moving only
    the Session half into the primitive would have left the identical race open
    for Runs, which close far more often than Sessions do.
    """
    session, run = _tree(env)
    action_id, _ = _action(env)
    with env:
        env.execute(
            "UPDATE runs SET status = 'succeeded', completed_at = started_at "
            "WHERE run_id = ?", (run.run_id,),
        )
    with pytest.raises(TerminalLifecycleLinkError, match="not running"):
        with env:
            domain_store.link_action_hierarchy(
                env, action_id, project_id=session.project_id,
                session_id=session.session_id, run_id=run.run_id,
            )


def test_an_identical_replay_still_succeeds_under_a_terminal_session(env):
    """Replay is decided before any lifecycle check, and must stay that way.

    Re-requesting the linkage a row already has is a no-op that returns False.
    If the lifecycle predicate were consulted first, retrying a committed
    operation would start failing as history closed behind it -- and an
    already-linked Action would appear to need relinking.
    """
    session, run = _tree(env)
    action_id, decision_id = _action(env)
    with env:
        assert domain_store.link_action_hierarchy(
            env, action_id, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        ) is True
        assert domain_store.link_decision_hierarchy(
            env, decision_id, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        ) is True
        env.execute(
            "UPDATE sessions SET status = 'cancelled', ended_at = started_at "
            "WHERE session_id = ?", (session.session_id,),
        )
        env.execute(
            "UPDATE runs SET status = 'cancelled', completed_at = started_at "
            "WHERE run_id = ?", (run.run_id,),
        )

    before = env.execute(
        "SELECT project_id, session_id, run_id FROM actions WHERE action_id = ?",
        (action_id,),
    ).fetchone()
    with env:
        assert domain_store.link_action_hierarchy(
            env, action_id, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        ) is False
    assert tuple(env.execute(
        "SELECT project_id, session_id, run_id FROM actions WHERE action_id = ?",
        (action_id,),
    ).fetchone()) == tuple(before)


def test_a_different_linkage_is_still_a_reparent_conflict(env):
    """Write-once still outranks the lifecycle check."""
    session, run = _tree(env)
    other_session, other_run = _tree(env, key="other")
    action_id, _ = _action(env)
    with env:
        domain_store.link_action_hierarchy(
            env, action_id, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        )
    with pytest.raises(HierarchyReparentError):
        with env:
            domain_store.link_action_hierarchy(
                env, action_id, project_id=other_session.project_id,
                session_id=other_session.session_id, run_id=other_run.run_id,
            )


@pytest.mark.parametrize("break_it", ["run_from_another_session", "run_from_another_project"])
def test_a_membership_mismatch_is_named_as_a_mismatch_not_as_terminal(env, break_it):
    """Membership is classified BEFORE state.

    An UPDATE whose WHERE fails never reaches migration 033's triggers, so this
    disambiguation is the only thing standing between a caller and a misleading
    answer. Reporting a cross-tree id as "terminal" would send them looking at
    lifecycle state for a problem that is actually a wrong id.
    """
    session, run = _tree(env)
    other_session, other_run = _tree(env, key="other")
    action_id, _ = _action(env)

    if break_it == "run_from_another_session":
        wrong = (session.project_id, session.session_id, other_run.run_id)
    else:
        wrong = (other_session.project_id, session.session_id, run.run_id)

    with pytest.raises(HierarchyMismatchError):
        with env:
            domain_store.link_action_hierarchy(
                env, action_id, project_id=wrong[0], session_id=wrong[1], run_id=wrong[2],
            )


@pytest.mark.parametrize("missing", ["session", "run"])
def test_a_dangling_parent_is_reported_as_a_database_error(env, missing):
    """Absent is not the same as closed, and not the same as mismatched."""
    session, run = _tree(env)
    action_id, _ = _action(env)
    session_id = session.session_id if missing == "run" else "no-such-session"
    run_id = run.run_id if missing == "session" else "no-such-run"
    with pytest.raises(DatabaseError, match="No (session|run) found"):
        with env:
            domain_store.link_action_hierarchy(
                env, action_id, project_id=session.project_id,
                session_id=session_id, run_id=run_id,
            )


def test_a_standalone_action_is_untouched_by_the_barrier(env):
    """Phase 1 records have no hierarchy, so nothing here can apply to them."""
    action_id, decision_id = _action(env)
    with env:
        assert domain_store.link_action_hierarchy(
            env, action_id, project_id=None, session_id=None, run_id=None,
        ) is False
        assert domain_store.link_decision_hierarchy(
            env, decision_id, project_id=None, session_id=None, run_id=None,
        ) is False
    row = env.execute(
        "SELECT project_id, session_id, run_id FROM actions WHERE action_id = ?",
        (action_id,),
    ).fetchone()
    assert tuple(row) == (None, None, None)


# --- HTTP boundaries --------------------------------------------------------


@pytest.mark.parametrize("closing", ["session", "run"])
def test_the_decisions_route_answers_409_when_the_lifecycle_closes_mid_request(
    monkeypatch, closing,
):
    """/decisions rechecks inside its own transaction, so this is unreachable in
    production -- but if the primitive's guard ever does fire here it must be a
    409, not the 503 the broad persistence handler would otherwise give."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session, run = _open_tree(client)
    _close_after_validation(monkeypatch, _closer(
        conn,
        session_id=session["session_id"] if closing == "session" else None,
        run_id=run["run_id"] if closing == "run" else None,
    ))

    actions_before = conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0]
    response = client.post(
        "/decisions",
        json={"action": make_action_dict(agent_id="agent-1"),
              "session_id": session["session_id"], "run_id": run["run_id"]},
        headers=_headers("decision-race"),
    )
    assert response.status_code == 409, response.get_json()
    assert response.get_json()["error"]["code"] == "invalid_lifecycle_transition"
    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == actions_before, (
        "a refused link must roll the Action back with it"
    )


@pytest.mark.parametrize(
    "route,payload",
    [
        ("/filesystem/operations", {"operation": "read", "path": "file.txt"}),
        ("/shell/operations", {"operation": "run", "executable": "echo",
                               "arguments": ["hi"]}),
        ("/git/operations", {"operation": "commit", "message": "m"}),
    ],
)
@pytest.mark.parametrize(
    "error,expected_code",
    [
        (TerminalLifecycleLinkError("session is completed, not active"),
         "invalid_lifecycle_transition"),
        (HierarchyReparentError("already linked"),
         "hierarchy_reparenting_conflict"),
    ],
    ids=["terminal_lifecycle", "hierarchy"],
)
def test_every_guarded_route_maps_linkage_errors_to_409(
    route, payload, error, expected_code,
):
    """The catch-tuple wiring, asserted through the status code.

    Both classes extend ``Exception`` rather than ``ValueError``, so neither was
    in the guarded routes' except tuples. Escaping the route means app.py's
    catch-all answers **500 internal_error** for an ordinary client conflict --
    and for HierarchyReparentError that was already true before this change, a
    latent misreport this test also closes. A missing tuple entry fails here.
    """
    app = _app()
    facade = _RaisingFacade(error)
    app.config.update(
        VOSCUS_GUARDED_FILESYSTEM=facade, VOSCUS_GUARDED_SHELL=facade,
        VOSCUS_GUARDED_GIT=facade,
    )
    client = app.test_client()
    session, run = _open_tree(client)

    response = client.post(
        route,
        json={**payload, "session_id": session["session_id"], "run_id": run["run_id"]},
        headers=_headers(f"guarded-{expected_code}-{route.strip('/').replace('/', '-')}"),
    )
    assert response.status_code == 409, (route, response.status_code, response.get_json())
    assert response.get_json()["error"]["code"] == expected_code


# --- writer census ----------------------------------------------------------


def test_the_linkage_writer_set_has_not_changed():
    """Exactly three production callers of each linkage wrapper.

    The guard lives in the shared primitive precisely so it cannot be bypassed,
    but that argument only holds while the primitive really is the only way in.
    A fourth caller is not necessarily wrong -- it just has to be classified,
    and given route wiring for the 409, before the change is accepted.
    """
    expected = {
        "link_action_hierarchy": {
            "create_decision",
            "AgentRuntime._identify_for_ledger",
            "GitHubGateway._run_owned",
        },
        "link_decision_hierarchy": {
            "create_decision",
            "AgentRuntime._identify_for_ledger",
            "GitHubGateway._run_owned",
        },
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
        if source.name == "domain_store.py":
            continue  # the definitions themselves
        walk(ast.parse(source.read_text(encoding="utf-8"), filename=str(source)), [], source)

    assert found == expected, (
        "A new hierarchy-linkage caller appeared. It inherits the terminal-lifecycle "
        "guard automatically, but its surface needs a mapping so the refusal reaches "
        f"the caller as 409 rather than 500. Expected {expected}, found {found}."
    )


def test_corrupted_pre_guard_rows_are_still_readable(env):
    """Defence in depth, not a data migration.

    A database written before this guard could hold an Action linked into a
    closed Session. Those rows stay readable -- the guard refuses new writes and
    says nothing about existing history.
    """
    session, run = _tree(env)
    action_id, _ = _action(env)
    with legacy_hierarchy_writes(env):
        with env:
            env.execute(
                "UPDATE sessions SET status = 'completed', ended_at = started_at "
                "WHERE session_id = ?", (session.session_id,),
            )
            env.execute(
                "UPDATE actions SET project_id = ?, session_id = ?, run_id = ? "
                "WHERE action_id = ?",
                (session.project_id, session.session_id, run.run_id, action_id),
            )
    loaded = domain_store.load_canonical_action(env, action_id)
    assert loaded is not None
    assert domain_store.load_session(env, session.session_id).status is (
        SessionStatus.COMPLETED
    )
    assert domain_store.load_run(env, run.run_id).status is RunStatus.RUNNING
