"""Operator Project-wide Session and Run reads.

These are the reads no agent credential can perform, and the reason
`ProjectOperatorReads` exists as a separate class rather than a boolean on the
agent path (docs/phase2-scope.md §10.6 D4).

The split is asserted **structurally and behaviourally**, because neither alone
is enough:

- `inspect.signature` proves no operator method can even be *told* about an
  agent, so an agent-scoped query cannot be widened by passing `None`. It says
  nothing about whether the SQL is right.
- cross-agent fixtures prove the operator path actually returns rows from
  several agents while the agent path returns only its own. That says nothing
  about whether a future edit could add an `agent_id=None` parameter.

`project_id` still scopes every read. Operator authority is deployment-wide, so
it selects the *resource*, never the caller's permission — but a read that
crossed Projects would still be wrong, and that is tested too.
"""

from __future__ import annotations

import inspect

import pytest

from tests.approvals_support import ADMIN_KEY, CURSOR_KEY
from tests.project_provisioning import provision_for_app
from tests.query_count_support import count_queries
from voscus.app import create_app
from voscus.config import Config
from voscus.db.project_service import ProjectOperatorReads

# Every spelling of "an agent" an operator method must never accept. Matched
# against parameter NAMES, so a rename to something equivalent still trips it.
_AGENT_PARAMETERS = frozenset({
    "agent", "agent_id", "owner_agent_id", "agent_ids", "principal",
    "principal_id", "actor", "actor_id", "include_all_agents", "all_agents",
})


class _Cfg(Config):  # pylint: disable=too-few-public-methods,missing-class-docstring
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1", "key-2": "agent-2"}
    VOSCUS_ADMIN_KEY = ADMIN_KEY
    VOSCUS_OPERATOR_KEYS = {ADMIN_KEY: "operator-alice"}
    VOSCUS_CURSOR_SIGNING_KEY = CURSOR_KEY


def _admin():
    return {"X-Voscus-Admin-Key": ADMIN_KEY}


def _agent(key="key-1", project="alpha", operation_key=None):
    headers = {"X-Voscus-API-Key": key, "X-Voscus-Project-Key": project}
    if operation_key:
        headers["Idempotency-Key"] = operation_key
    return headers


@pytest.fixture(name="app")
def _app():
    app = create_app(_Cfg)
    provision_for_app(app, project_key="alpha", agent_ids=("agent-1", "agent-2"))
    provision_for_app(app, project_key="beta", agent_ids=("agent-1",))
    return app


def _project_id(app, project_key):
    return app.config["VOSCUS_DB_SERVICE"].connection.execute(
        "SELECT project_id FROM project_keys WHERE project_key = ?", (project_key,),
    ).fetchone()["project_id"]


def _make_session(client, *, key="key-1", project="alpha", tag="s"):
    return client.post(
        "/sessions", json={"agent_name": "codex"},
        headers=_agent(key, project, f"op-{project}-{key}-{tag}"),
    ).get_json()["session_id"]


def _make_run(client, session_id, *, key="key-1", project="alpha", tag="r"):
    return client.post(
        f"/sessions/{session_id}/runs", json={"objective": "work"},
        headers=_agent(key, project, f"op-{project}-{key}-{tag}"),
    ).get_json()["run_id"]


def _ids(payload, key, field):
    return [item[field] for item in payload[key]]


# --- the split is structural ----------------------------------------------------

def test_no_operator_read_accepts_an_agent_identifier():
    """D4, enforced rather than documented.

    A method that could be *told* about an agent is one keyword away from being
    an agent-scoped query, and the next reader would reasonably assume the
    ownership dimension had been considered.
    """
    offenders = {}
    for name, method in inspect.getmembers(ProjectOperatorReads, inspect.isfunction):
        if name.startswith("_"):
            continue
        taken = set(inspect.signature(method).parameters) & _AGENT_PARAMETERS
        if taken:
            offenders[name] = sorted(taken)

    assert offenders == {}, f"operator reads accepting an agent identifier: {offenders}"


def test_every_operator_read_requires_a_project_scope():
    """The resource scope is never optional, even though authority is deployment-wide."""
    exempt = {"list_projects", "list_projects_page"}  # deployment-wide by definition
    missing = []
    for name, method in inspect.getmembers(ProjectOperatorReads, inspect.isfunction):
        if name.startswith("_") or name in exempt:
            continue
        # `project_ids` counts: a batched read scopes by a COLLECTION of
        # Projects and still cannot return anything for one the caller did not
        # name. What matters is that some Project scope is required, not its
        # arity.
        parameters = set(inspect.signature(method).parameters)
        if not parameters & {"project_id", "project_ids"}:
            missing.append(name)

    assert missing == [], f"operator reads with no project scope: {missing}"


@pytest.mark.parametrize("method_name", ["project_keys_for", "project_counts_for"])
def test_batched_operator_reads_scope_the_whole_requested_project_set(method_name):
    parameters = inspect.signature(
        getattr(ProjectOperatorReads, method_name)
    ).parameters

    assert "project_ids" in parameters
    assert "project_id" not in parameters
    assert not set(parameters) & _AGENT_PARAMETERS


def test_no_operator_read_has_a_widening_flag():
    """No boolean may remove a predicate."""
    suspicious = ("include", "all_", "disable", "unscoped", "any_")
    offenders = {}
    for name, method in inspect.getmembers(ProjectOperatorReads, inspect.isfunction):
        if name.startswith("_"):
            continue
        flags = [
            parameter for parameter in inspect.signature(method).parameters
            if any(parameter.startswith(prefix) for prefix in suspicious)
        ]
        if flags:
            offenders[name] = flags

    assert offenders == {}


# --- the split is behavioural ---------------------------------------------------

def test_the_operator_run_listing_spans_agents(app):
    client = app.test_client()
    mine = _make_run(client, _make_session(client, key="key-1", tag="a"), tag="a")
    theirs = _make_run(
        client, _make_session(client, key="key-2", tag="b"), key="key-2", tag="b",
    )

    payload = client.get(
        f"/projects/{_project_id(app, 'alpha')}/runs?limit=100", headers=_admin(),
    ).get_json()

    assert {mine, theirs} <= set(_ids(payload, "runs", "run_id"))


def test_the_agent_run_listing_does_not(app):
    """The same fixture through the agent path returns only its own.

    Paired with the test above so the two paths are shown to differ, rather than
    the operator one merely being asserted to be wide.
    """
    client = app.test_client()
    mine = _make_run(client, _make_session(client, key="key-1", tag="a"), tag="a")
    theirs = _make_run(
        client, _make_session(client, key="key-2", tag="b"), key="key-2", tag="b",
    )

    payload = client.get("/runs?limit=100", headers=_agent("key-1")).get_json()

    assert mine in _ids(payload, "runs", "run_id")
    assert theirs not in _ids(payload, "runs", "run_id")


def test_the_operator_listing_still_cannot_cross_projects(app):
    """Deployment-wide authority does not mean an unscoped query."""
    client = app.test_client()
    in_alpha = _make_run(
        client, _make_session(client, project="alpha", tag="a"), project="alpha", tag="a",
    )
    in_beta = _make_run(
        client, _make_session(client, project="beta", tag="b"), project="beta", tag="b",
    )

    payload = client.get(
        f"/projects/{_project_id(app, 'alpha')}/runs?limit=100", headers=_admin(),
    ).get_json()

    assert in_alpha in _ids(payload, "runs", "run_id")
    assert in_beta not in _ids(payload, "runs", "run_id")


def test_an_agent_filter_narrows_the_operator_run_listing(app):
    client = app.test_client()
    _make_run(client, _make_session(client, key="key-1", tag="a"), tag="a")
    theirs = _make_run(
        client, _make_session(client, key="key-2", tag="b"), key="key-2", tag="b",
    )

    payload = client.get(
        f"/projects/{_project_id(app, 'alpha')}/runs?agent_id=agent-2&limit=100",
        headers=_admin(),
    ).get_json()

    assert _ids(payload, "runs", "run_id") == [theirs]


# --- detail reads ----------------------------------------------------------------

def test_an_operator_can_read_another_agents_session_detail(app):
    client = app.test_client()
    theirs = _make_session(client, key="key-2", tag="b")

    response = client.get(
        f"/projects/{_project_id(app, 'alpha')}/sessions/{theirs}", headers=_admin(),
    )

    assert response.status_code == 200
    assert response.get_json()["owner_agent_id"] == "agent-2"


def test_a_session_detail_read_is_project_scoped(app):
    """A Session from another Project is not readable through this path."""
    client = app.test_client()
    in_beta = _make_session(client, project="beta", tag="b")

    response = client.get(
        f"/projects/{_project_id(app, 'alpha')}/sessions/{in_beta}", headers=_admin(),
    )

    assert response.status_code == 404


def test_a_run_detail_read_is_project_scoped(app):
    client = app.test_client()
    in_beta = _make_run(
        client, _make_session(client, project="beta", tag="b"), project="beta", tag="b",
    )

    response = client.get(
        f"/projects/{_project_id(app, 'alpha')}/runs/{in_beta}", headers=_admin(),
    )

    assert response.status_code == 404


def test_a_detail_read_carries_trusted_last_activity(app):
    client = app.test_client()
    run = _make_run(client, _make_session(client, tag="a"), tag="a")

    body = client.get(
        f"/projects/{_project_id(app, 'alpha')}/runs/{run}", headers=_admin(),
    ).get_json()

    assert body["last_activity_at"].endswith("+00:00")
    assert body["started_at"].endswith("+00:00")


def test_an_unknown_project_is_reported_by_name_to_an_operator(app):
    """Operators hold deployment-wide authority, so existence is not a secret.

    This is the deliberate asymmetry with the agent surface, which is
    non-disclosing.
    """
    response = app.test_client().get("/projects/no-such/runs", headers=_admin())

    assert response.status_code == 404
    assert response.get_json()["error"]["code"] == "project_not_found"


# --- pagination and cost ----------------------------------------------------------

def test_the_operator_run_listing_pages_without_losing_rows(app):
    client = app.test_client()
    session = _make_session(client, tag="a")
    expected = {_make_run(client, session, tag=f"r{i}") for i in range(6)}
    project_id = _project_id(app, "alpha")

    seen, token = [], None
    for _ in range(20):
        query = f"/projects/{project_id}/runs?limit=2" + (f"&cursor={token}" if token else "")
        payload = client.get(query, headers=_admin()).get_json()
        seen.extend(_ids(payload, "runs", "run_id"))
        token = payload["next_cursor"]
        if token is None:
            break

    assert set(seen) == expected
    assert len(seen) == len(set(seen))


def test_an_operator_cursor_cannot_resume_another_projects_run_listing(app):
    client = app.test_client()
    for tag in ("a", "b", "c"):
        _make_run(client, _make_session(client, tag=tag), tag=tag)
    alpha, beta = _project_id(app, "alpha"), _project_id(app, "beta")
    token = client.get(
        f"/projects/{alpha}/runs?limit=1", headers=_admin(),
    ).get_json()["next_cursor"]

    response = client.get(
        f"/projects/{beta}/runs?limit=1&cursor={token}", headers=_admin(),
    )

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_cursor"


def test_the_operator_listing_writes_nothing(app):
    client = app.test_client()
    _make_run(client, _make_session(client, tag="a"), tag="a")
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    project_id = _project_id(app, "alpha")
    before = conn.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"]

    _response, log = count_queries(
        conn, lambda: client.get(f"/projects/{project_id}/runs", headers=_admin()),
    )

    assert log.of_kind("INSERT") == []
    assert log.of_kind("UPDATE") == []
    assert conn.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"] == before


def test_an_agent_credential_cannot_reach_the_operator_routes(app):
    """The endpoints are operator-only; an agent key is not an operator key."""
    project_id = _project_id(app, "alpha")

    response = app.test_client().get(
        f"/projects/{project_id}/runs", headers=_agent("key-1"),
    )

    assert response.status_code in (401, 403)
