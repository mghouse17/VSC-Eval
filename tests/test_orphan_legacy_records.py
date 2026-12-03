"""Legacy records that predate the Phase 2 hierarchy: two shapes, not one.

Collapsing them produces false statements, so they are named separately:

**Hierarchy orphan** -- a Phase 1 Action / Decision / Execution / Approval with
no Phase 2 linkage at all (``project_id``, ``session_id``, ``run_id`` null).

**Legacy-unowned lifecycle row** -- a Session or Run that *has* valid Project
linkage but no ``owner_agent_id``.

The tempting summary "an orphan is unreachable through Project-scoped paths" is
false in both directions. An orphaned Execution stays readable to its owning
agent, because ``GET /executions/{id}`` authorizes against the owning **Action's
agent_id** and never consults Session/Run ownership -- agent ownership and
Project linkage are independent. And a legacy-unowned Session is invisible to
agent reads yet plainly visible on the operator Project listing, which exists
precisely to span all agents.

Nothing here invents a Project to make a legacy record presentable. That would
fabricate governance history that never happened.
"""

from __future__ import annotations

import sqlite3
from uuid import uuid4

import pytest

from tests.approvals_support import ADMIN_KEY
from tests.factories import make_action_dict
from tests.project_provisioning import provision_for_app
from voscus.app import create_app
from voscus.config import Config
from voscus.db import domain_store
from voscus.db.audit_hash import verify_audit_chain


class OrphanConfig(Config):
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1", "key-2": "agent-2"}
    VOSCUS_ADMIN_KEY = ADMIN_KEY
    VOSCUS_CURSOR_SIGNING_KEY = "test-cursor-signing-key-32-bytes!"
    VOSCUS_OPERATOR_KEYS = {ADMIN_KEY: "operator-alice"}


def _headers(operation_key: str, *, key="key-1"):
    return {
        "X-Voscus-API-Key": key,
        "X-Voscus-Project-Key": "orph",
        "Idempotency-Key": operation_key,
    }


def _admin():
    return {"X-Voscus-Admin-Key": ADMIN_KEY}


def _app():
    app = create_app(OrphanConfig)
    provision_for_app(app, project_key="orph", agent_ids=("agent-1", "agent-2"))
    return app


def _standalone_decision(client, *, tag="orphan", escalating=False):
    """A Phase 1 shaped request: no session_id, no run_id. Still supported."""
    overrides = ({"action_type": "permission_grant", "target_system": "cloud"}
                 if escalating else {})
    response = client.post(
        "/decisions",
        json={"action": make_action_dict(id=uuid4(), agent_id="agent-1", **overrides)},
        headers=_headers(f"d-{tag}"),
    )
    assert response.status_code == 200, response.get_json()
    return response.get_json()


def _project_id(conn):
    return conn.execute(
        "SELECT project_id FROM project_keys WHERE project_key = 'orph'"
    ).fetchone()[0]


def _insert_legacy_session(conn) -> str:
    """A Session with real Project linkage and no agent owner -- the Phase 1 shape.

    Written through the persistence primitive rather than the managed path,
    because ownership is assigned by a later UPDATE that only the managed path
    performs; migration 038 then freezes it. So "unowned" is a row that never
    acquired an owner, never one that had its owner removed.
    """
    from voscus.domain_model.action import ActorRef
    from voscus.domain_model.enums import ActorType, SessionStatus
    from voscus.domain_model.session import Session

    legacy = Session(
        project_id=_project_id(conn), source="api",
        actor=ActorRef(actor_type=ActorType.AGENT, actor_id="agent-1",
                       agent_name="legacy"),
        status=SessionStatus.ACTIVE,
    )
    with conn:
        domain_store.insert_session(conn, legacy)
    return legacy.session_id


def _insert_legacy_run(conn, session_id: str) -> str:
    from voscus.domain_model.enums import RunStatus
    from voscus.domain_model.run import Run

    legacy = Run(
        project_id=_project_id(conn), session_id=session_id, run_type="agent_task",
        status=RunStatus.RUNNING, initiated_by="phase-1",
    )
    with conn:
        domain_store.insert_run(conn, legacy)
    return legacy.run_id


# --- what an orphan is ------------------------------------------------------

def test_a_standalone_request_creates_a_wholly_unlinked_record():
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    body = _standalone_decision(client)

    for table, column in (("actions", "action_id"), ("decisions", "decision_id")):
        row = conn.execute(
            f"SELECT project_id, session_id, run_id FROM {table} "  # nosec B608
            f"WHERE {column} = ?",
            (body["action_id"] if table == "actions" else body["decision_id"],),
        ).fetchone()
        assert tuple(row) == (None, None, None), f"{table} must stay unlinked"

    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 0


def test_an_orphan_stays_readable_through_the_database_readers():
    """These are database readers, not authenticated operator endpoints -- the
    distinction matters, because "readable" here says nothing about who may see
    it over HTTP."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    body = _standalone_decision(client, tag="readable", escalating=True)

    assert domain_store.load_canonical_action(conn, body["action_id"]) is not None
    assert domain_store.load_decision(conn, body["decision_id"]) is not None
    approval_id = conn.execute(
        "SELECT escalation_id FROM escalations LIMIT 1"
    ).fetchone()[0]
    assert domain_store.load_approval(conn, approval_id) is not None
    assert verify_audit_chain(conn).valid is True


# --- per-shape HTTP behaviour ------------------------------------------------

def test_an_orphaned_execution_stays_readable_to_its_owning_agent(tmp_path):
    """The case that makes "orphans are invisible over HTTP" false.

    `GET /executions/{id}` authorizes through the owning Action's `agent_id`;
    it never consults Session or Run ownership. So losing Project linkage does
    not cost an agent access to its own execution record.
    """
    from voscus.db.execution_service import ExecutionService

    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    body = _standalone_decision(client, tag="exec")

    execution = ExecutionService(conn).create_execution(
        action_id=body["action_id"], decision_id=body["decision_id"],
        executor_type="connector", executor_id="github-1",
        request_id="req-orphan", idempotency_key="orphan-exec",
    )
    conn.commit()

    linkage = conn.execute(
        "SELECT project_id, session_id, run_id FROM executions WHERE execution_id = ?",
        (execution.execution_id,),
    ).fetchone()
    assert tuple(linkage) == (None, None, None), "precondition: the execution is an orphan"

    owner = client.get(
        f"/executions/{execution.execution_id}", headers=_headers("x-own"),
    )
    assert owner.status_code == 200, owner.get_json()

    stranger = client.get(
        f"/executions/{execution.execution_id}", headers=_headers("x-other", key="key-2"),
    )
    assert stranger.status_code in (403, 404), (
        "agent ownership still gates it; only the owning agent may read it"
    )


def test_an_orphaned_approval_follows_action_ownership_like_an_orphaned_execution():
    """The one agent Approval read path (GET /approvals/{id}, own approvals only)
    authorizes against the owning **Action's agent_id**, exactly as
    GET /executions/{id} does -- so, like the orphaned execution above, an
    orphaned Approval is readable by its owning agent and by no other agent.
    Everything else on /approvals (the listing, and every resolution) stays an
    operator question, orphan or not. Contract: docs/approvals.md "Agent read
    access"."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    created = _standalone_decision(client, tag="appr", escalating=True)
    approval_id = conn.execute(
        "SELECT escalation_id FROM escalations LIMIT 1"
    ).fetchone()[0]
    assert created["approval_id"] == approval_id

    assert client.get(f"/approvals/{approval_id}", headers=_admin()).status_code == 200
    assert client.get("/approvals", headers=_admin()).status_code == 200

    owner = client.get(f"/approvals/{approval_id}", headers=_headers("a1"))
    assert owner.status_code == 200, owner.get_json()
    assert "history" not in owner.get_json(), "agents get the envelope, never the detail"

    stranger = client.get(f"/approvals/{approval_id}", headers=_headers("a2", key="key-2"))
    assert stranger.status_code == 404, stranger.get_json()

    # The listing is not an agent read path for anyone.
    for headers in (_headers("l1"), _headers("l2", key="key-2")):
        denied = client.get("/approvals", headers=headers)
        assert denied.status_code in (401, 403), denied.get_json()


def test_a_legacy_unowned_session_is_hidden_from_agents_but_visible_to_the_operator():
    """Project linkage without agent ownership. Invisible to the agent-owned
    read, which filters on owner_agent_id -- and plainly listed by the operator
    endpoint that exists to span every agent."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    # Inserted unowned rather than stripped: migration 038 makes ownership
    # immutable once set, so a Phase 1 row is one that never had an owner --
    # which is exactly how insert_session writes it (ownership arrives later, by
    # a separate UPDATE the managed path performs and this one does not).
    session_id = _insert_legacy_session(conn)

    hidden = client.get(f"/sessions/{session_id}", headers=_headers("g-legacy"))
    assert hidden.status_code == 404, "agent reads filter on owner_agent_id"

    project_id = conn.execute(
        "SELECT project_id FROM project_keys WHERE project_key = 'orph'"
    ).fetchone()[0]
    listed = client.get(f"/projects/{project_id}/sessions", headers=_admin())
    assert listed.status_code == 200
    ids = [row["session_id"] for row in listed.get_json()["sessions"]]
    assert session_id in ids, (
        "the operator Project listing spans all agents, owned or not"
    )


def test_a_legacy_unowned_run_is_hidden_from_agents_and_listed_by_operators():
    """The decision Chunk B's guard demanded, now that the endpoint exists.

    Chunk B recorded "no operator Run endpoint exists for it to appear on" and
    left a tripwire so that adding one would force an explicit choice rather than
    inheriting a behaviour. Chunk C added `GET /projects/{id}/runs`.

    **The choice is: identical to Sessions.** Hidden from agent reads, which
    filter on `owner_agent_id`; listed by the operator endpoint, which spans
    every agent by design. Any other answer would make Sessions and Runs disagree
    about the same class of row on two endpoints an operator reads side by side.

    Nothing is fabricated to make the row presentable: it keeps its null
    `owner_agent_id`, and the response says so.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session_id = _insert_legacy_session(conn)
    run_id = _insert_legacy_run(conn, session_id)

    assert client.get(
        f"/runs/{run_id}", headers=_headers("g-run"),
    ).status_code == 404, "agent reads filter on owner_agent_id"

    project_id = conn.execute(
        "SELECT project_id FROM project_keys WHERE project_key = 'orph'"
    ).fetchone()[0]
    listed = client.get(
        f"/projects/{project_id}/runs?limit=100", headers=_admin(),
    )

    assert listed.status_code == 200
    rows = listed.get_json()["runs"]
    assert run_id in [row["run_id"] for row in rows], (
        "the operator Project listing spans all agents, owned or not"
    )
    assert next(
        row for row in rows if row["run_id"] == run_id
    )["owner_agent_id"] is None, "the absent owner is reported, not invented"


def test_a_legacy_unowned_run_is_also_reachable_as_an_operator_detail_read():
    """The detail endpoint follows the listing; one row, one visibility rule."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session_id = _insert_legacy_session(conn)
    run_id = _insert_legacy_run(conn, session_id)
    project_id = conn.execute(
        "SELECT project_id FROM project_keys WHERE project_key = 'orph'"
    ).fetchone()[0]

    response = client.get(f"/projects/{project_id}/runs/{run_id}", headers=_admin())

    assert response.status_code == 200
    assert response.get_json()["owner_agent_id"] is None


# --- what may not happen to them --------------------------------------------

def test_a_half_linked_request_is_refused_rather_than_partially_linked():
    app = _app()
    client = app.test_client()
    session = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers("s-half"),
    ).get_json()
    refused = client.post(
        "/decisions",
        json={"action": make_action_dict(id=uuid4(), agent_id="agent-1"),
              "session_id": session["session_id"]},
        headers=_headers("d-half"),
    )
    assert refused.status_code == 409, refused.get_json()
    assert refused.get_json()["error"]["code"] == "incomplete_hierarchy"


def test_no_public_surface_links_an_already_recorded_orphan():
    """The primitive permits unlinked -> fully linked exactly once, but nothing
    reachable over HTTP performs it: every caller links an Action it created in
    the same transaction. So `created_at` is a faithful join time today -- and a
    future reconciliation API would have to carry its own link timestamp, since
    that assumption is what makes it faithful."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    body = _standalone_decision(client, tag="nolink")

    before = conn.execute(
        "SELECT project_id, session_id, run_id FROM actions WHERE action_id = ?",
        (body["action_id"],),
    ).fetchone()
    routes = {str(rule) for rule in app.url_map.iter_rules()}
    for suspicious in ("/actions/<action_id>/link", "/reconcile", "/backfill"):
        assert suspicious not in routes, f"{suspicious} would need its own contract"
    assert tuple(before) == (None, None, None)


def test_an_unknown_project_key_is_still_refused_without_disclosure():
    """No Project is fabricated for a legacy caller, and an unknown key reveals
    nothing about whether it exists."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    before = conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0]
    refused = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers={"X-Voscus-API-Key": "key-1", "X-Voscus-Project-Key": "no-such-project",
                 "Idempotency-Key": "s-unknown"},
    )
    assert refused.status_code in (403, 404), refused.get_json()
    assert conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0] == before, (
        "an unknown key must never mint a Project"
    )


def test_an_orphan_contributes_no_activity_to_any_run():
    """Activity is scoped by linkage, so an unlinked record belongs to no Run's
    timeline -- and cannot be smuggled onto one."""
    from voscus.db.last_activity import run_last_activity_at

    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers("s-act"),
    ).get_json()
    run = client.post(
        f"/sessions/{session['session_id']}/runs", json={"objective": "work"},
        headers=_headers("r-act"),
    ).get_json()
    settled = run_last_activity_at(conn, run["run_id"])
    _standalone_decision(client, tag="act")
    assert run_last_activity_at(conn, run["run_id"]) == settled
