"""Project provisioning, identity, and the agent/operator authorization split.

Every test here pins a claim in docs/phase2-scope.md §10.2 and §10.6. The two
authorization dimensions under test are deliberately different in kind:

* **agent** reads need BOTH a resolved ``project_id`` AND agent ownership, and
  fail **non-disclosingly** — an agent cannot tell "no such Project" from
  "not yours";
* **operator** reads are **deployment-scoped** — an authenticated operator sees
  every Project — and may name what is missing, because existence is not a
  secret from an operator.
"""

from __future__ import annotations

import hashlib
import inspect
import sqlite3

import pytest

from voscus.app import create_app
from voscus.config import Config
from voscus.db.project_service import (
    ProjectConflictError,
    ProjectNotFoundError,
    ProjectOperatorReads,
    ProjectService,
)
from voscus.db.scopes import OperatorContext
from voscus.db.store import connect_db, initialize_db


class ProjectsConfig(Config):
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_OPERATOR_KEYS = {"operator-key": "operator-alice"}
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1", "key-2": "agent-2"}


def _app():
    return create_app(ProjectsConfig)


def _op(operation_key="op-1"):
    return {"X-Voscus-Admin-Key": "operator-key", "Idempotency-Key": operation_key}


def _agent(key="key-1", operation_key="op-1", project_key="project-1"):
    headers = {"X-Voscus-API-Key": key, "Idempotency-Key": operation_key}
    if project_key is not None:
        headers["X-Voscus-Project-Key"] = project_key
    return headers


def _service(app):
    return ProjectService(app.config["VOSCUS_DB_SERVICE"].connection)


def _reads(app):
    return ProjectOperatorReads(
        app.config["VOSCUS_DB_SERVICE"].connection,
        operator=OperatorContext(operator_id="operator-alice"),
    )


def _conn(tmp_path, name="projects.db"):
    conn = connect_db(str(tmp_path / name))
    initialize_db(conn)
    return conn


# --- provisioning -----------------------------------------------------------


def test_project_creation_is_explicit_idempotent_and_audited():
    client = _app().test_client()
    body = {"project_key": "acme", "name": "Acme", "description": "the acme repo"}

    created = client.post("/projects", json=body, headers=_op("create-acme"))
    assert created.status_code == 201
    project = created.get_json()
    assert project["project_keys"] == ["acme"]
    assert project["created_by"] == "operator-alice"
    assert created.headers["Location"] == f"/projects/{project['project_id']}"

    # Replay: same key, same intent -> the SAME canonical id, not a new Project.
    replay = client.post("/projects", json=body, headers=_op("create-acme"))
    assert replay.status_code == 200
    assert replay.get_json()["project_id"] == project["project_id"]

    # Contradictory reuse of the key is refused rather than silently applied.
    conflict = client.post(
        "/projects", json={"project_key": "acme", "name": "Different"},
        headers=_op("create-acme"),
    )
    assert conflict.status_code == 409
    assert conflict.get_json()["error"]["code"] == "idempotency_conflict"


def test_project_creation_emits_audit_evidence():
    app = _app()
    client = app.test_client()
    client.post(
        "/projects",
        json={"project_key": "audited", "name": "Audited", "grant_agent_ids": ["agent-1"]},
        headers=_op("create-audited"),
    )
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    events = [
        row["event_type"] for row in conn.execute(
            "SELECT event_type FROM audit_log WHERE event_type LIKE 'project_%' "
            "ORDER BY rowid ASC"
        ).fetchall()
    ]
    assert events == ["project_created", "project_grant_added"]


def test_default_project_key_can_be_explicitly_provisioned_and_used_without_header():
    app = _app()
    client = app.test_client()
    created = client.post(
        "/projects",
        json={
            "project_key": "__default__", "name": "Default workspace",
            "grant_agent_ids": ["agent-1"],
        },
        headers=_op("create-default"),
    )
    assert created.status_code == 201, created.get_json()

    # No Project header: the agent boundary resolves the explicitly provisioned
    # default key. This must never create another Project implicitly.
    session = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers={"X-Voscus-API-Key": "key-1", "Idempotency-Key": "default-session"},
    )
    assert session.status_code == 201, session.get_json()
    connection = app.config["VOSCUS_DB_SERVICE"].connection
    stored_project_id = connection.execute(
        "SELECT project_id FROM sessions WHERE session_id = ?",
        (session.get_json()["session_id"],),
    ).fetchone()[0]
    assert stored_project_id == created.get_json()["project_id"]
    assert connection.execute(
        "SELECT COUNT(*) FROM projects"
    ).fetchone()[0] == 1


def test_project_creation_requires_the_operator_credential():
    client = _app().test_client()
    body = {"project_key": "nope", "name": "Nope"}
    agent_attempt = client.post(
        "/projects", json=body,
        headers={"X-Voscus-API-Key": "key-1", "Idempotency-Key": "agent-tries"},
    )
    assert agent_attempt.status_code in (401, 403)
    assert client.post("/projects", json=body, headers={"Idempotency-Key": "k"}).status_code \
        in (401, 403)


def test_project_creation_rejects_reserved_keys():
    client = _app().test_client()
    refused = client.post(
        "/projects", json={"project_key": "system:internal", "name": "Reserved"},
        headers=_op("reserved"),
    )
    assert refused.status_code == 400


# --- identity: many keys -> one Project, never the reverse (D7) -------------


def test_many_keys_resolve_to_one_project_but_a_key_binds_to_only_one(tmp_path):
    conn = _conn(tmp_path)
    try:
        service = ProjectService(conn)
        project, _ = service.create_project(
            project_key="canonical", name="Core", owner="operator-alice",
            grant_agent_ids=("agent-1",), operation_key="k1",
        )
        conn.commit()
        # A second key for the SAME Project: legal, and the point of D7.
        conn.execute(
            "INSERT INTO project_keys (project_key, project_id, created_by) VALUES (?,?,?)",
            ("alias", project.project_id, "operator-alice"),
        )
        conn.commit()
        service.grant_agent(
            project_id=project.project_id, agent_id="agent-1",
            project_key="alias", actor_id="operator-alice",
        )
        conn.commit()
        assert service.resolve_key_for_agent(project_key="canonical", agent_id="agent-1") \
            == project.project_id
        assert service.resolve_key_for_agent(project_key="alias", agent_id="agent-1") \
            == project.project_id

        # The reverse is impossible: a key is the PRIMARY KEY, so it can never
        # point at two Projects.
        other, _ = service.create_project(
            project_key="other", name="Other", owner="operator-alice", operation_key="k2",
        )
        conn.commit()
        try:
            conn.execute(
                "INSERT INTO project_keys (project_key, project_id, created_by) "
                "VALUES (?,?,?)", ("canonical", other.project_id, "operator-alice"),
            )
            raise AssertionError("a project_key must not bind to a second Project")
        except sqlite3.IntegrityError:
            conn.rollback()
    finally:
        conn.close()


def test_project_keys_has_no_unique_constraint_on_project_id(tmp_path):
    """Guards D7 against a future 'tidy-up'.

    A UNIQUE here would silently forbid aliasing and historical-key retention,
    and the failure would surface far from the change that caused it.
    """
    conn = _conn(tmp_path, "cardinality.db")
    try:
        for index in conn.execute("PRAGMA index_list('project_keys')").fetchall():
            if not index["unique"]:
                continue
            columns = [
                row["name"] for row in
                conn.execute(f"PRAGMA index_info('{index['name']}')").fetchall()
            ]
            assert columns != ["project_id"], (
                f"{index['name']} makes project_id unique; a Project must be able "
                "to carry several keys (phase2-scope 10.6 D7)"
            )
    finally:
        conn.close()


def test_a_caller_cannot_choose_the_canonical_project_id_through_the_key(tmp_path):
    """The key namespace and the identity namespace never cross.

    Sending a real project_id as the KEY resolves nothing: identity is minted
    server-side and is not reachable from caller-controlled input.
    """
    conn = _conn(tmp_path, "spoof.db")
    try:
        service = ProjectService(conn)
        project, _ = service.create_project(
            project_key="real", name="Real", owner="operator-alice",
            grant_agent_ids=("agent-1",), operation_key="k1",
        )
        conn.commit()
        try:
            service.resolve_key_for_agent(
                project_key=project.project_id, agent_id="agent-1",
            )
            raise AssertionError("a project_id must not work as a project_key")
        except ProjectNotFoundError:
            pass
    finally:
        conn.close()


# --- header alias -----------------------------------------------------------


def test_legacy_and_modern_project_headers_resolve_identically_but_must_agree():
    app = _app()
    client = app.test_client()
    client.post(
        "/projects",
        json={"project_key": "project-1", "name": "P1", "grant_agent_ids": ["agent-1"]},
        headers=_op("mk-p1"),
    )

    modern = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers={"X-Voscus-API-Key": "key-1", "Idempotency-Key": "s-modern",
                 "X-Voscus-Project-Key": "project-1"},
    )
    legacy = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers={"X-Voscus-API-Key": "key-1", "Idempotency-Key": "s-legacy",
                 "X-Voscus-Project-ID": "project-1"},
    )
    assert modern.status_code == 201 and legacy.status_code == 201

    # Same session is reachable through either spelling: one meaning, two names.
    fetched = client.get(
        f"/sessions/{modern.get_json()['session_id']}",
        headers={"X-Voscus-API-Key": "key-1", "X-Voscus-Project-ID": "project-1"},
    )
    assert fetched.status_code == 200

    # Both spellings with the same value is fine (safe during a rollout)...
    agreeing = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers={"X-Voscus-API-Key": "key-1", "Idempotency-Key": "s-both",
                 "X-Voscus-Project-Key": "project-1",
                 "X-Voscus-Project-ID": "project-1"},
    )
    assert agreeing.status_code == 201

    # ...but disagreeing values are refused, never silently resolved one way.
    conflict = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers={"X-Voscus-API-Key": "key-1", "Idempotency-Key": "s-conflict",
                 "X-Voscus-Project-Key": "project-1",
                 "X-Voscus-Project-ID": "project-2"},
    )
    assert conflict.status_code == 400
    assert conflict.get_json()["error"]["code"] == "conflicting_project_headers"


# --- agent authorization: both dimensions, non-disclosing -------------------


def test_agent_reads_require_both_project_and_ownership():
    app = _app()
    client = app.test_client()
    for key, agents in (("project-1", ["agent-1", "agent-2"]), ("project-2", ["agent-1"])):
        client.post(
            "/projects", json={"project_key": key, "name": key, "grant_agent_ids": agents},
            headers=_op(f"mk-{key}"),
        )
    session_id = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_agent(operation_key="s1"),
    ).get_json()["session_id"]

    # same project + owning agent -> visible
    assert client.get(
        f"/sessions/{session_id}",
        headers={"X-Voscus-API-Key": "key-1", "X-Voscus-Project-Key": "project-1"},
    ).status_code == 200

    # every other combination is a NON-DISCLOSING 404 that never echoes the id
    for api_key, project_key in (
        ("key-2", "project-1"),   # same project, different agent
        ("key-1", "project-2"),   # different project, same agent
        ("key-2", "project-2"),   # different project, different agent
    ):
        response = client.get(
            f"/sessions/{session_id}",
            headers={"X-Voscus-API-Key": api_key, "X-Voscus-Project-Key": project_key},
        )
        assert response.status_code == 404, (api_key, project_key)
        assert session_id not in str(response.get_json())


def test_an_ungranted_agent_cannot_create_records_under_a_project_key():
    """The grant is the ONLY thing standing here.

    Read paths also carry a per-record owner_agent_id filter, which masks a
    broken grant check: a cross-agent read still 404s even if resolution is
    wrong. Creation has no such second line of defence — if the grant is not
    enforced, an ungranted agent silently attaches records to another team's
    Project. That is the case this test isolates.
    """
    app = _app()
    client = app.test_client()
    client.post(
        "/projects",
        json={"project_key": "walled", "name": "Walled", "grant_agent_ids": ["agent-1"]},
        headers=_op("mk-walled"),
    )
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    before = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]

    refused = client.post(
        "/sessions", json={"agent_name": "intruder"},
        headers=_agent(key="key-2", operation_key="intrude", project_key="walled"),
    )
    assert refused.status_code == 404
    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == before

    # And the granted agent is unaffected.
    assert client.post(
        "/sessions", json={"agent_name": "codex"},
        headers=_agent(key="key-1", operation_key="allowed", project_key="walled"),
    ).status_code == 201


# --- operator authorization: deployment-scoped (D8) -------------------------


def test_operator_sees_every_project_and_every_agents_sessions():
    app = _app()
    client = app.test_client()
    client.post(
        "/projects",
        json={"project_key": "shared", "name": "Shared",
              "grant_agent_ids": ["agent-1", "agent-2"]},
        headers=_op("mk-shared"),
    )
    client.post(
        "/projects", json={"project_key": "other", "name": "Other"},
        headers=_op("mk-other"),
    )
    for api_key, op_key in (("key-1", "s-a"), ("key-2", "s-b")):
        assert client.post(
            "/sessions", json={"agent_name": "codex"},
            headers=_agent(key=api_key, operation_key=op_key, project_key="shared"),
        ).status_code == 201

    projects = client.get("/projects", headers={"X-Voscus-Admin-Key": "operator-key"})
    assert projects.status_code == 200
    listed = {p["project_keys"][0] for p in projects.get_json()["projects"]}
    # Deployment-scoped: the operator holds no per-Project grant and still sees
    # a Project no agent was granted.
    assert {"shared", "other"} <= listed

    shared_id = next(
        p["project_id"] for p in projects.get_json()["projects"]
        if p["project_keys"] == ["shared"]
    )
    sessions = client.get(
        f"/projects/{shared_id}/sessions", headers={"X-Voscus-Admin-Key": "operator-key"},
    )
    assert sessions.status_code == 200
    owners = {s["owner_agent_id"] for s in sessions.get_json()["sessions"]}
    assert owners == {"agent-1", "agent-2"}, "operator must see across agents"


def test_operator_naming_a_nonexistent_project_gets_a_named_404():
    """Not an "ungranted" Project — no operator->Project grant model exists (D8).

    The operator contract is deliberately the opposite of the agent one: an
    operator holds deployment-wide authority, so absence is reported plainly
    rather than hidden.
    """
    client = _app().test_client()
    missing = client.get(
        "/projects/01a00000-0000-7000-8000-000000000000",
        headers={"X-Voscus-Admin-Key": "operator-key"},
    )
    assert missing.status_code == 404
    assert missing.get_json()["error"]["code"] == "project_not_found"


def test_agents_cannot_reach_the_operator_project_surface():
    client = _app().test_client()
    for path in ("/projects", "/projects/whatever", "/projects/whatever/sessions"):
        assert client.get(path, headers={"X-Voscus-API-Key": "key-1"}).status_code \
            in (401, 403), path


# --- structural separation (D4 / D10) ---------------------------------------


def test_operator_reads_expose_no_agent_dimension():
    """The split must be structural, not conventional.

    If a Project-wide read could be obtained by passing an agent argument (or
    omitting one), the boundary would depend on every future caller getting an
    argument right. Instead the operator class simply has no such parameter.
    """
    for name, method in inspect.getmembers(ProjectOperatorReads, inspect.isfunction):
        if name.startswith("__"):
            continue
        params = set(inspect.signature(method).parameters)
        assert not params & {"agent_id", "owner_agent_id", "include_all_agents"}, (
            f"ProjectOperatorReads.{name} takes an agent dimension"
        )


def test_authorization_arguments_are_explicit_and_keyword_only():
    """No ambient ownership state: scope is always passed in.

    This is what lets a future tenant dimension be threaded through without
    rewriting every query.
    """
    for cls in (ProjectService, ProjectOperatorReads):
        for name, method in inspect.getmembers(cls, inspect.isfunction):
            if name.startswith("_"):
                continue
            for param in inspect.signature(method).parameters.values():
                if param.name in {"self", "project_id", "project_key", "agent_id"}:
                    if param.name == "self":
                        continue
                    assert param.kind is inspect.Parameter.KEYWORD_ONLY, (
                        f"{cls.__name__}.{name} takes {param.name} positionally"
                    )


def test_resolution_has_exactly_one_canonical_path(tmp_path):
    """Only ProjectService may read project_keys (D10).

    Two resolution paths is how an authorization check drifts from the thing
    that is supposed to enforce it.
    """
    import pathlib

    readers = []
    for path in pathlib.Path("src/voscus").rglob("*.py"):
        if "__pycache__" in str(path):
            continue
        text = path.read_text(encoding="utf-8")
        if "FROM project_keys" in text or "INTO project_keys" in text:
            readers.append(path.name)
    assert set(readers) == {"project_service.py"}, (
        "project_keys must be read by exactly one module; "
        f"found {sorted(readers)}"
    )


def test_unknown_key_and_missing_grant_are_indistinguishable(tmp_path):
    conn = _conn(tmp_path, "indistinguishable.db")
    try:
        service = ProjectService(conn)
        service.create_project(
            project_key="granted", name="Granted", owner="operator-alice",
            grant_agent_ids=("agent-1",), operation_key="k1",
        )
        conn.commit()
        errors = []
        for key, agent in (("granted", "agent-2"), ("never-existed", "agent-1")):
            try:
                service.resolve_key_for_agent(project_key=key, agent_id=agent)
                raise AssertionError(f"{key}/{agent} should not resolve")
            except ProjectNotFoundError as exc:
                errors.append(str(exc))
        assert errors[0] == errors[1], "the two misses must be indistinguishable"
    finally:
        conn.close()


def test_only_a_grant_matching_the_global_key_binding_can_authorize(tmp_path):
    conn = _conn(tmp_path, "resolved-grants.db")
    try:
        service = ProjectService(conn)
        first, _ = service.create_project(
            project_key="first", name="First", owner="operator-alice",
            grant_agent_ids=("agent-1",), operation_key="k1",
        )
        second, _ = service.create_project(
            project_key="second", name="Second", owner="operator-alice", operation_key="k2",
        )
        with pytest.raises(ProjectConflictError):
            service.grant_agent(
                project_id=second.project_id, agent_id="agent-1",
                project_key="first", actor_id="operator-alice",
            )

        # Defense in depth for direct SQL or an old repair script: a malformed
        # grant is excluded by the canonical view and grants no authority.
        conn.execute(
            "INSERT INTO api_project_scopes (agent_id, project_scope, project_id) "
            "VALUES (?, ?, ?)",
            ("agent-raw", "first", second.project_id),
        )
        conn.commit()
        with pytest.raises(ProjectNotFoundError):
            service.resolve_key_for_agent(project_key="first", agent_id="agent-raw")
        assert service.resolve_key_for_agent(
            project_key="first", agent_id="agent-1",
        ) == first.project_id
    finally:
        conn.close()


def test_rebinding_a_key_to_another_project_is_refused(tmp_path):
    conn = _conn(tmp_path, "rebind.db")
    try:
        service = ProjectService(conn)
        service.create_project(
            project_key="taken", name="First", owner="operator-alice", operation_key="k1",
        )
        conn.commit()
        try:
            service.create_project(
                project_key="taken", name="Second", owner="operator-alice",
                operation_key="k2",
            )
            raise AssertionError("rebinding a key must be refused")
        except ProjectConflictError:
            pass
    finally:
        conn.close()


def test_gateway_provisioned_project_is_usable_by_the_workspace_executor(tmp_path):
    """The split-role deployment's provisioning path, end to end.

    In the containment topology the operator provisions through the
    **provider_gateway** (the only role serving /projects) while the agent
    opens sessions against the **workspace_executor** (the only role serving
    /sessions). Those are separate processes; they agree only because every
    service mounts the same voscus_data volume and DB path.

    That cross-role hand-off is the assumption the containment proof rests on,
    so it is pinned here rather than discovered in a 15-minute docker run.
    """
    db_path = str(tmp_path / "shared.db")

    class _Shared(Config):
        TESTING = True
        VOSCUS_DB_PATH = db_path
        VOSCUS_POLICY_PATH = "policies/examples.yaml"
        # Split roles require SHA-256 verifiers rather than plaintext keys —
        # the same constraint the containment deployment operates under.
        VOSCUS_OPERATOR_KEYS = {
            "sha256:" + hashlib.sha256(b"operator-key").hexdigest(): "operator-alice",
        }
        VOSCUS_AGENT_KEYS = {
            "sha256:" + hashlib.sha256(b"key-1").hexdigest(): "agent-1",
        }

    gateway = create_app(type("Gateway", (_Shared,), {
        "VOSCUS_SERVICE_ROLE": "provider_gateway",
    }))
    executor = create_app(type("Executor", (_Shared,), {
        "VOSCUS_SERVICE_ROLE": "workspace_executor",
    }))

    created = gateway.test_client().post(
        "/projects",
        json={"project_key": "shared-role", "name": "Shared",
              "grant_agent_ids": ["agent-1"]},
        headers=_op("cross-role"),
    )
    assert created.status_code == 201, created.get_json()

    # The executor does not serve /projects at all...
    assert executor.test_client().get(
        "/projects", headers={"X-Voscus-Admin-Key": "operator-key"},
    ).status_code == 404
    # ...and the gateway does not serve /sessions.
    assert gateway.test_client().post(
        "/sessions", json={"agent_name": "codex"},
        headers=_agent(project_key="shared-role"),
    ).status_code == 404

    # But the key provisioned on one resolves on the other.
    session = executor.test_client().post(
        "/sessions", json={"agent_name": "codex"},
        headers=_agent(operation_key="cross-role-session", project_key="shared-role"),
    )
    assert session.status_code == 201, session.get_json()

    # An unprovisioned key is refused on the executor.
    refused = executor.test_client().post(
        "/sessions", json={"agent_name": "codex"},
        headers=_agent(operation_key="never-provisioned", project_key="no-such-key"),
    )
    assert refused.status_code == 404
