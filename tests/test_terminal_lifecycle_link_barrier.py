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
from voscus.db.audit_hash import verify_audit_chain
from voscus.db.lifecycle_service import SessionRunLifecycleService
from voscus.db.txn import immediate_transaction
from voscus.db.service import DatabaseService
from voscus.db.store import DatabaseError, connect_db, initialize_db
from voscus.domain_model.enums import RunStatus, SessionStatus
from voscus.engine.orchestrator import evaluate_action
from voscus.agent_runtime.models import RuntimeContext
from voscus.guarded_files.models import (
    FilesystemActionRequest,
    FilesystemOperation,
)
from tests import agent_runtime_support as runtime_support
from tests import github_gateway_support as gateway_support
from voscus.db import action_relationships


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


_GOVERNANCE_TABLES = (
    "actions", "decisions", "escalations", "executions", "action_relationships",
)


def _all_event_types(conn) -> list[str]:
    return [
        row[0] for row in conn.execute(
            "SELECT event_type FROM audit_log ORDER BY rowid"
        ).fetchall()
    ]


def _governance_counts(conn) -> dict[str, int]:
    return {
        table: conn.execute(
            f"SELECT COUNT(*) FROM {table}"  # nosec B608 - fixed names
        ).fetchone()[0]
        for table in _GOVERNANCE_TABLES
    }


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

# --- every terminal Run state, and the history it keeps ---------------------


@pytest.mark.parametrize(
    "terminal", ["succeeded", "failed", "cancelled", "timed_out"],
)
def test_no_terminal_run_state_accepts_a_new_link(env, terminal):
    """All four, not just the one the original test happened to reach.

    The guard reads ``r.status = 'running'``, so a single terminal case would
    pass against an implementation that special-cased only that value.
    """
    session, run = _tree(env, key=f"terminal-{terminal}")
    action_id, _ = _action(env, request_id=f"seed-{terminal}")
    completed_at = "2099-01-01T00:00:00+00:00"
    failure = ", failure_code = 'reported_failed'" if terminal == "failed" else ""
    with env:
        env.execute(
            f"UPDATE runs SET status = ?, completed_at = ?{failure} "  # nosec B608
            "WHERE run_id = ?",
            (terminal, completed_at, run.run_id),
        )
    with pytest.raises(TerminalLifecycleLinkError, match="not running"):
        with env:
            domain_store.link_action_hierarchy(
                env, action_id, project_id=session.project_id,
                session_id=session.session_id, run_id=run.run_id,
            )


@pytest.mark.parametrize("terminal", ["failed", "cancelled"])
def test_a_failed_or_cancelled_run_retains_every_record_made_before_it_ended(
    terminal, tmp_path,
):
    """Partial history is the point of recording it at all.

    A Run that failed halfway is the case an operator most needs to read, so
    termination must not delete, detach, or rewrite anything created before it.

    **The fixture has to be real for this to mean anything.** An earlier version
    recorded one Action through ``/decisions`` and then asserted that five
    governance tables were unchanged -- but three of them were empty, so those
    assertions compared ``[] == []`` and would have passed against a Run
    termination that wiped the escalation, execution and relationship tables
    outright. With one Action, ``ORDER BY rowid`` proved nothing about ordering
    either. So the history below is built through production routes and services
    and every table is asserted non-empty *before* the snapshot is taken.

    Two separate assertions after termination, because they are different claims
    and only one of them is "nothing changed": every pre-existing row stays
    byte-identical **in rowid order**, and the audit log grows by **exactly
    one** row -- the ``run_completed`` event. A test asserting the audit count
    was unchanged would be asserting the transition never happened.
    """
    (tmp_path / "a.txt").write_text("hello")
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session, run = _open_tree(client)

    def decide(tag, **overrides):
        response = client.post(
            "/decisions",
            json={
                "action": make_action_dict(id=uuid4(), agent_id="agent-1", **overrides),
                "session_id": session["session_id"], "run_id": run["run_id"],
            },
            headers=_headers(f"retain-{tag}-{terminal}"),
        )
        assert response.status_code == 200, response.get_json()
        return response.get_json()

    # Two linked Actions with their Decisions -- the second escalates against
    # policies/examples.yaml, which is what puts a row in `escalations`.
    first = decide("allow")
    second = decide("escalate", action_type="permission_grant", target_system="cloud")
    assert second["decision"] == "ESCALATE", second

    project_id = conn.execute(
        "SELECT project_id FROM runs WHERE run_id = ?", (run["run_id"],)
    ).fetchone()["project_id"]

    # A third Action carrying an Execution, through the real runtime rather than
    # an insert -- `executions` is only written by something that actually runs.
    runtime, _db, executions = runtime_support.make_runtime(conn)
    context = RuntimeContext(
        actor=runtime_support.ACTOR, project_id=project_id,
        session_id=session["session_id"], run_id=run["run_id"],
    )
    executed = runtime.execute(
        runtime_support.fs_connector(tmp_path),
        FilesystemActionRequest(operation=FilesystemOperation.READ, path="a.txt"),
        context, operation_key=f"retain-run-{terminal}",
    )
    assert executed.execution_id

    # A PARENT_OF edge, through the sole authoritative writer.
    relationship_id, created = action_relationships.record_parent_of(
        conn, parent_id=first["action_id"], child_id=second["action_id"],
        project_id=project_id, created_by="agent-1",
    )
    assert created

    def snapshot(table):
        return [tuple(row) for row in conn.execute(
            f"SELECT * FROM {table} ORDER BY rowid"  # nosec B608 - fixed names
        ).fetchall()]

    before = {table: snapshot(table) for table in _GOVERNANCE_TABLES}
    audit_before = snapshot("audit_log")

    # The guard that makes every assertion below discriminating. Without it, an
    # empty table silently turns "unchanged" into a tautology.
    for table in _GOVERNANCE_TABLES:
        assert before[table], f"{table} fixture must be non-empty"
    assert len(before["actions"]) >= 2, "rowid ordering is untestable across one row"

    ended = client.patch(
        f"/runs/{run['run_id']}",
        json={"status": terminal, "summary": f"ended {terminal}"},
        headers=_headers(f"retain-end-{terminal}"),
    )
    assert ended.status_code == 200, ended.get_json()

    for table in _GOVERNANCE_TABLES:
        assert snapshot(table) == before[table], (
            f"{table} must be byte-identical after termination"
        )

    audit_after = snapshot("audit_log")
    assert audit_after[: len(audit_before)] == audit_before, (
        "termination must not rewrite or reorder a single historical audit row"
    )
    assert len(audit_after) == len(audit_before) + 1, (
        "exactly one row is appended -- the run_completed event"
    )
    assert conn.execute(
        "SELECT event_type FROM audit_log ORDER BY rowid DESC LIMIT 1"
    ).fetchone()["event_type"] == "run_completed"
    assert verify_audit_chain(conn).valid is True

    # And every kind of retained record is still readable through the reader
    # production uses for it -- retention means legible, not merely present.
    for row in conn.execute("SELECT action_id FROM actions").fetchall():
        assert domain_store.load_canonical_action(conn, row["action_id"]) is not None
    approval_id = conn.execute(
        "SELECT escalation_id FROM escalations LIMIT 1"
    ).fetchone()["escalation_id"]
    assert domain_store.load_approval(conn, approval_id) is not None
    assert executions.get_execution(executed.execution_id) is not None
    assert action_relationships.relationship_row(conn, relationship_id) is not None


def test_an_identical_link_replay_survives_run_termination(env):
    """Re-requesting a linkage a row already has must keep working.

    Otherwise retrying a committed operation would begin failing as history
    closed behind it -- and the row would look like it needed relinking.
    """
    session, run = _tree(env, key="replay-after-run")
    action_id, decision_id = _action(env, request_id="replay-after-run")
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
            "UPDATE runs SET status = 'failed', completed_at = ?, "
            "failure_code = 'reported_failed' WHERE run_id = ?",
            ("2099-01-01T00:00:00+00:00", run.run_id),
        )

    before = tuple(env.execute(
        "SELECT project_id, session_id, run_id FROM actions WHERE action_id = ?",
        (action_id,),
    ).fetchone())
    with env:
        assert domain_store.link_action_hierarchy(
            env, action_id, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        ) is False
    assert tuple(env.execute(
        "SELECT project_id, session_id, run_id FROM actions WHERE action_id = ?",
        (action_id,),
    ).fetchone()) == before


@pytest.mark.parametrize(
    "terminal", ["succeeded", "failed", "cancelled", "timed_out"],
)
def test_the_decisions_route_refuses_every_terminal_run(terminal):
    """The pre-dispatch check, across all four states.

    This is the guard that fires in production -- the primitive's guard behind it
    is defence in depth for the race, covered separately.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session, run = _open_tree(client)
    summary = {"failed": "reason", "cancelled": "reason"}.get(terminal)
    body = {"status": terminal}
    if summary:
        body["summary"] = summary
    assert client.patch(
        f"/runs/{run['run_id']}", json=body, headers=_headers(f"end-{terminal}"),
    ).status_code == 200

    actions_before = conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0]
    refused = client.post(
        "/decisions",
        json={"action": make_action_dict(agent_id="agent-1"),
              "session_id": session["session_id"], "run_id": run["run_id"]},
        headers=_headers(f"late-{terminal}"),
    )
    assert refused.status_code == 409, refused.get_json()
    assert refused.get_json()["error"]["code"] == "invalid_lifecycle_transition"
    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == actions_before


@pytest.mark.parametrize(
    "route,payload",
    [
        ("/filesystem/operations", {"operation": "read", "path": "file.txt"}),
        ("/shell/operations", {"operation": "run", "executable": "echo",
                               "arguments": ["hi"]}),
        ("/git/operations", {"operation": "commit", "message": "m"}),
    ],
)
def test_every_guarded_route_refuses_a_terminal_run_before_dispatch(route, payload):
    """The guarded surfaces, through the guard that actually fires there.

    These routes validate the hierarchy in the route and link later, inside the
    runtime's own transaction. In production the route check is what refuses a
    terminal Run, so that is what is asserted here; the primitive's guard closing
    the window between the two is proven separately, against the primitive.

    The facade is one that fails loudly if called: reaching it would mean the
    lifecycle check did not run.
    """
    app = _app()
    facade = _RaisingFacade(AssertionError("the request must be refused before dispatch"))
    app.config.update(
        VOSCUS_GUARDED_FILESYSTEM=facade, VOSCUS_GUARDED_SHELL=facade,
        VOSCUS_GUARDED_GIT=facade,
    )
    client = app.test_client()
    session, run = _open_tree(client)
    assert client.patch(
        f"/runs/{run['run_id']}", json={"status": "succeeded"},
        headers=_headers("guarded-end"),
    ).status_code == 200

    response = client.post(
        route,
        json={**payload, "session_id": session["session_id"], "run_id": run["run_id"]},
        headers=_headers(f"guarded-late-{route.strip('/').replace('/', '-')}"),
    )
    assert response.status_code == 409, (route, response.status_code, response.get_json())
    assert response.get_json()["error"]["code"] == "invalid_lifecycle_transition"


def test_the_link_primitive_refuses_a_closed_run_inside_a_transaction(env):
    """The primitive alone, driven directly -- defence in depth.

    This does not go through any writer: it opens the transaction itself and
    calls ``link_action_hierarchy``, so it pins the guard's own behaviour
    independently of whoever calls it. The real-writer case is
    ``test_the_agent_runtime_refuses_to_link_into_a_closed_run`` below; keeping
    both means a regression in either the guard or the caller is caught by the
    test that names it.
    """
    session, run = _tree(env, key="runtime")
    with env:
        env.execute(
            "UPDATE runs SET status = 'cancelled', completed_at = ? WHERE run_id = ?",
            ("2099-01-01T00:00:00+00:00", run.run_id),
        )

    actions_before = env.execute("SELECT COUNT(*) FROM actions").fetchone()[0]
    with pytest.raises(TerminalLifecycleLinkError):
        with immediate_transaction(env):
            action_id, _decision_id = _action(env, request_id="runtime-late")
            domain_store.link_action_hierarchy(
                env, action_id, project_id=session.project_id,
                session_id=session.session_id, run_id=run.run_id,
            )
    assert env.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == actions_before, (
        "the Action must roll back with the refused linkage"
    )


def test_the_agent_runtime_refuses_to_link_into_a_closed_run(tmp_path):
    """The real writer, through its real public entry point.

    ``AgentRuntime`` is not an HTTP boundary and performs no lifecycle check of
    its own, so ``_close_after_validation`` -- which patches the *route's*
    ``resolve_hierarchy`` precheck -- would be inert here. The Run is simply
    terminal before ``execute`` is called, and the only thing standing between
    the request and an Action linked under closed history is the primitive's
    guard inside ``_identify_for_ledger``.

    A **read** is used deliberately. ``execute`` claims the outer operation
    ledger only ``if mutation``, so a read claims no ledger row and emits no
    ``operation_ledger_claimed`` event -- while ``_identify_for_ledger`` still
    takes its linkage branch when ``ledger is None``. The barrier is therefore
    reached with nothing else legitimately left behind, which is what lets the
    residue assertions below be as strict as they are. (With a mutation the
    expectation would differ: the ledger is claimed *before* linkage and
    ``_release_ledger`` releases the lease rather than deleting the row, so
    ``operation_ledger_claimed``/``_released`` would be expected evidence.)
    """
    (tmp_path / "a.txt").write_text("original")
    conn = runtime_support.new_conn(tmp_path)
    try:
        session, run = _tree(conn, key="rt")
        runtime, _db, executions = runtime_support.make_runtime(conn)

        # Linkage is guarded on `context.run_id is not None`, so an unlinked
        # context would never reach the barrier at all.
        context = RuntimeContext(
            actor=runtime_support.ACTOR, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        )

        with conn:
            conn.execute(
                "UPDATE runs SET status = 'cancelled', completed_at = ? WHERE run_id = ?",
                ("2099-01-01T00:00:00+00:00", run.run_id),
            )

        before = _governance_counts(conn)
        audit_before = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]

        request = FilesystemActionRequest(
            operation=FilesystemOperation.READ, path="a.txt",
        )
        with pytest.raises(TerminalLifecycleLinkError):
            runtime.execute(
                runtime_support.fs_connector(tmp_path), request, context,
                operation_key="rt-late-read",
            )

        # The persist + audit + link transaction rolled back as one unit.
        assert _governance_counts(conn) == before, (
            "the Action and Decision must roll back with the refused linkage"
        )

        # No connector side effect, expressed through observable governance
        # boundaries -- a read leaves no external trace, so "the file was not
        # read" is not assertable without instrumenting the executor.
        assert conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0] == 0
        assert "guarded_fs_executed" not in runtime_support.event_types(conn)
        assert (tmp_path / "a.txt").read_text() == "original"

        # Committed state, read on a fresh connection: no creation evidence
        # survived the rollback, and the chain is intact.
        fresh = connect_db(str(tmp_path / "voscus.db"))
        try:
            assert fresh.execute(
                "SELECT COUNT(*) FROM audit_log"
            ).fetchone()[0] == audit_before, (
                "a refused link must leave no committed audit evidence"
            )
            assert verify_audit_chain(fresh).valid is True
        finally:
            fresh.close()
    finally:
        conn.close()


_MUTATING_METHODS = ("POST", "PATCH", "PUT", "DELETE")

_PR_BODY = {
    "operation": "create_pull_request",
    "repository": "octocat/hello-world",
    "title": "Title",
    "head": "feature",
    "base": "dev",
}


def _gateway_app():
    """The barrier app with a **real** ``GitHubGateway`` over a fake provider.

    Every other route test here injects a stub gateway, which is right for
    testing route wiring and wrong for this: the claim is about what the gateway
    itself does to its ledger and its linkage when the Run closes underneath it.
    """
    app = _app()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    transport = gateway_support.FakeTransport().route(
        "POST", "/pulls", 201, gateway_support.pr_json(number=42, base="dev"),
    )
    app.config["VOSCUS_GITHUB_GATEWAY"] = gateway_support.make_gateway(conn, transport)
    return app, conn, transport


def test_the_github_gateway_refuses_to_link_into_a_run_that_closes_mid_request(monkeypatch):
    """The gateway path, through the window that actually exists there.

    The route validates the hierarchy and dispatches later, so the Run can end
    between the two. ``_close_after_validation`` makes that window
    deterministic -- and unlike the runtime, the gateway genuinely is reached
    through ``resolve_hierarchy``, so the seam applies.
    """
    app, conn, transport = _gateway_app()
    client = app.test_client()
    session, run = _open_tree(client)
    _close_after_validation(monkeypatch, _closer(conn, run_id=run["run_id"]))

    before = _governance_counts(conn)
    audit_before = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]

    response = client.post(
        "/github/operations",
        json={**_PR_BODY, "session_id": session["session_id"], "run_id": run["run_id"]},
        headers=_headers("gateway-late"),
    )

    assert response.status_code == 409, response.get_json()
    assert response.get_json()["error"]["code"] == "invalid_lifecycle_transition"

    # No MUTATING provider request. Preflight legitimately issues observational
    # GETs before linkage is reached, so "no requests at all" would be the wrong
    # assertion -- what must not happen is a side effect at the provider.
    mutating = [(m, url) for m, url in transport.calls if m in _MUTATING_METHODS]
    assert not mutating, f"a provider mutation escaped a refused request: {mutating}"
    assert not transport.called("POST", "/pulls")

    # persist + link + ledger-update share one transaction, so all of it rolled back.
    assert _governance_counts(conn) == before, (
        "no Action, Decision or execution may survive the refused linkage"
    )

    # The ledger row is NOT deleted, and that is correct: `execute` claims it
    # before persistence and the failure path *releases the lease* rather than
    # removing the row, so the operation stays resumable under the same key.
    rows = conn.execute(
        "SELECT status, action_id, decision_id, approval_id, execution_id, "
        "lease_owner, lease_expires_at FROM github_gateway_requests"
    ).fetchall()
    assert len(rows) == 1, f"expected exactly one claimed ledger row, got {len(rows)}"
    row = rows[0]
    assert row["status"] == "claimed", "the claim stands; only the lease is released"
    for column in ("action_id", "decision_id", "approval_id", "execution_id"):
        assert row[column] is None, f"{column} must not reference rolled-back work"
    assert row["lease_owner"] is None and row["lease_expires_at"] is None, (
        "the lease must be released so a replacement can fence immediately"
    )

    # No evidence for work that did not happen, and the chain still verifies.
    assert "github_gateway_evaluated" not in _all_event_types(conn)
    assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] >= audit_before
    assert verify_audit_chain(conn).valid is True


def test_the_github_gateway_replays_an_identical_request_under_a_running_run():
    """Gateway idempotency -- and only that.

    This deliberately does **not** claim anything about terminal Runs: once the
    Run is terminal the route's own precheck refuses before the gateway is
    reached, so no gateway-level test can prove terminal-link replay. That claim
    belongs to ``test_an_identical_link_replay_survives_run_termination``, which
    drives the primitive directly.
    """
    app, conn, _transport = _gateway_app()
    client = app.test_client()
    session, run = _open_tree(client)
    body = {**_PR_BODY, "session_id": session["session_id"], "run_id": run["run_id"]}

    first = client.post("/github/operations", json=body, headers=_headers("gw-replay"))
    assert first.status_code == 200, first.get_json()

    replay = client.post("/github/operations", json=body, headers=_headers("gw-replay"))
    assert replay.status_code == 200, replay.get_json()
    assert conn.execute(
        "SELECT COUNT(*) FROM github_gateway_requests"
    ).fetchone()[0] == 1, "a replay must not open a second ledger row"
