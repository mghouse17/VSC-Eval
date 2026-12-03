"""``POST /sessions/{id}/complete`` and ``/cancel`` — intent in the path.

``PATCH /sessions/{id}`` already reaches every terminal status and keeps
working. What it cannot do is stop a caller typing the wrong status into a body.
These routes put the intent in the path, and the contract that matters is that
they are the SAME operation: one completion fingerprint, so a retry crossing
routes replays rather than conflicting.

The tests therefore assert on the pair, never on one route alone -- a suite that
exercised each route in isolation would pass while the two drifted into separate
idempotency namespaces, which is exactly the defect worth catching.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest

from tests.project_provisioning import provision_for_app, provision_project
from voscus.app import create_app
from voscus.config import Config
from voscus.db.store import connect_db, initialize_db


class _Cfg(Config):  # pylint: disable=too-few-public-methods,missing-class-docstring
    TESTING = True
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1", "key-2": "agent-2"}
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"


# "project-2" is granted to agent-2 only, so agent-1 presenting it is a genuine
# missing grant rather than an unknown key.
_PROJECTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("project-1", ("agent-1",)),
    ("project-2", ("agent-2",)),
)


@pytest.fixture(name="app")
def _app():
    app = create_app(_Cfg)
    for project_key, agent_ids in _PROJECTS:
        provision_for_app(app, project_key=project_key, agent_ids=agent_ids)
    return app


def _headers(operation_key="op-1", *, key="key-1", project="project-1"):
    headers = {"X-Voscus-API-Key": key}
    if operation_key is not None:
        headers["Idempotency-Key"] = operation_key
    if project is not None:
        headers["X-Voscus-Project-Key"] = project
    return headers


def _start(client, *, operation_key="start-1", key="key-1", project="project-1"):
    response = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers=_headers(operation_key, key=key, project=project),
    )
    assert response.status_code == 201, response.get_json()
    return response.get_json()["session_id"]


def _audit_rows(app, session_id):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    return [
        row for row in conn.execute(
            "SELECT metadata_json FROM audit_log WHERE event_type = 'session_completed'"
        ).fetchall()
        if session_id in (row["metadata_json"] or "")
    ]


# --------------------------------------------------------------------------
# The happy paths, and the replay each route owes its own caller.
# --------------------------------------------------------------------------


def test_complete_ends_the_session_and_reports_it(app):
    client = app.test_client()
    session_id = _start(client)

    response = client.post(
        f"/sessions/{session_id}/complete", json={"summary": "done"},
        headers=_headers("finish-1"),
    )

    assert response.status_code == 200
    body = response.get_json()
    assert body["status"] == "completed"
    assert body["summary"] == "done"
    assert body["completed_at"] is not None


def test_cancel_ends_the_session_with_its_reason(app):
    client = app.test_client()
    session_id = _start(client)

    response = client.post(
        f"/sessions/{session_id}/cancel", json={"summary": "superseded"},
        headers=_headers("stop-1"),
    )

    assert response.status_code == 200
    body = response.get_json()
    assert body["status"] == "cancelled"
    assert body["summary"] == "superseded"
    # failure_summary marks a reported FAILURE specifically; a cancellation
    # carries its reason in `summary` alone.
    assert body["failure_summary"] is None
    assert body["failure_code"] is None


@pytest.mark.parametrize(
    "route, body", [("complete", {"summary": "done"}), ("cancel", {"summary": "why"})],
)
def test_the_same_key_replays_rather_than_transitioning_twice(app, route, body):
    client = app.test_client()
    session_id = _start(client)

    first = client.post(
        f"/sessions/{session_id}/{route}", json=body, headers=_headers("k"),
    )
    second = client.post(
        f"/sessions/{session_id}/{route}", json=body, headers=_headers("k"),
    )

    assert (first.status_code, second.status_code) == (200, 200)
    assert first.get_json()["completed_at"] == second.get_json()["completed_at"]
    assert len(_audit_rows(app, session_id)) == 1


@pytest.mark.parametrize("route", ["complete", "cancel"])
def test_the_same_key_with_a_different_summary_is_a_conflict(app, route):
    client = app.test_client()
    session_id = _start(client)
    client.post(
        f"/sessions/{session_id}/{route}", json={"summary": "first"},
        headers=_headers("k"),
    )

    response = client.post(
        f"/sessions/{session_id}/{route}", json={"summary": "second"},
        headers=_headers("k"),
    )

    assert response.status_code == 409
    assert response.get_json()["error"]["code"] == "idempotency_conflict"


# --------------------------------------------------------------------------
# Cross-route replay. The bodies differ by route -- PATCH names the status and
# the explicit routes must not -- so this is what proves the fingerprint is
# about the INTENT rather than about the request shape.
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "first_route, second_route, status, summary",
    [
        ("patch", "complete", "completed", "done"),
        ("complete", "patch", "completed", "done"),
        ("patch", "cancel", "cancelled", "why"),
        ("cancel", "patch", "cancelled", "why"),
    ],
)
def test_a_retry_through_the_other_route_replays(
    app, first_route, second_route, status, summary,
):
    client = app.test_client()
    session_id = _start(client)

    def send(route):
        if route == "patch":
            return client.patch(
                f"/sessions/{session_id}",
                json={"status": status, "summary": summary},
                headers=_headers("shared-key"),
            )
        return client.post(
            f"/sessions/{session_id}/{route}", json={"summary": summary},
            headers=_headers("shared-key"),
        )

    first = send(first_route)
    second = send(second_route)

    assert (first.status_code, second.status_code) == (200, 200), second.get_json()
    assert first.get_json()["status"] == second.get_json()["status"] == status
    # The decisive assertion: one transition, one event. Two fingerprints would
    # make the second call a 409, and two writes would make this 2.
    assert len(_audit_rows(app, session_id)) == 1


def test_a_cross_route_retry_changing_the_summary_still_conflicts(app):
    """Cross-route replay must not become cross-route amnesia."""
    client = app.test_client()
    session_id = _start(client)
    client.patch(
        f"/sessions/{session_id}", json={"status": "completed", "summary": "one"},
        headers=_headers("shared-key"),
    )

    response = client.post(
        f"/sessions/{session_id}/complete", json={"summary": "two"},
        headers=_headers("shared-key"),
    )

    assert response.status_code == 409
    assert response.get_json()["error"]["code"] == "idempotency_conflict"


# --------------------------------------------------------------------------
# The body contract.
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [
        pytest.param({}, id="no-body-at-all"),
        pytest.param({"json": {}}, id="empty-object"),
        pytest.param({"json": {"summary": None}}, id="explicit-null-summary"),
        pytest.param(
            {"data": b'{"summary": "done"}'}, id="object-without-content-type",
        ),
    ],
)
def test_complete_accepts_the_bodies_that_mean_no_summary_or_a_plain_one(app, kwargs):
    client = app.test_client()
    session_id = _start(client)

    response = client.post(
        f"/sessions/{session_id}/complete", headers=_headers("finish"), **kwargs,
    )

    assert response.status_code == 200, response.get_json()
    assert response.get_json()["status"] == "completed"


@pytest.mark.parametrize(
    "kwargs, code",
    [
        pytest.param({"data": b"{not json"}, "invalid_json", id="malformed"),
        pytest.param(
            {"data": b"null", "content_type": "application/json"},
            "invalid_request", id="json-null",
        ),
        pytest.param({"json": [1, 2]}, "invalid_request", id="array"),
        pytest.param({"json": "text"}, "invalid_request", id="scalar"),
        pytest.param(
            {"json": {"status": "failed"}}, "invalid_request", id="status-key",
        ),
        pytest.param(
            {"json": {"summary": 5}}, "invalid_request", id="non-string-summary",
        ),
        pytest.param(
            {"json": {"summary": "x" * 4097}}, "invalid_request", id="oversized",
        ),
    ],
)
def test_complete_refuses_the_bodies_that_mean_something_else(app, kwargs, code):
    """A refused body, never an ignored one.

    ``{"status": "failed"}`` is the case that matters: silently discarding it
    would return 200 for a request that asked for a different outcome.
    """
    client = app.test_client()
    session_id = _start(client)

    response = client.post(
        f"/sessions/{session_id}/complete", headers=_headers("finish"), **kwargs,
    )

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == code


@pytest.mark.parametrize(
    "body",
    [
        pytest.param({}, id="missing"),
        pytest.param({"summary": ""}, id="empty"),
        pytest.param({"summary": "   "}, id="whitespace-only"),
        pytest.param({"summary": "x" * 4097}, id="oversized"),
        pytest.param({"summary": 7}, id="non-string"),
    ],
)
def test_cancel_requires_a_real_reason(app, body):
    client = app.test_client()
    session_id = _start(client)

    response = client.post(
        f"/sessions/{session_id}/cancel", json=body, headers=_headers("stop"),
    )

    assert response.status_code == 400


def test_a_cancelled_session_keeps_the_callers_exact_bytes(app):
    """Only the emptiness CHECK strips; the stored value is what was sent."""
    client = app.test_client()
    session_id = _start(client)

    response = client.post(
        f"/sessions/{session_id}/cancel", json={"summary": "  spaced  "},
        headers=_headers("stop"),
    )

    assert response.get_json()["summary"] == "  spaced  "


# --------------------------------------------------------------------------
# Precedence. These pin the ORDER, which is compatibility with PATCH rather
# than a preference: the body is validated in the route, before the service
# resolves the Project.
# --------------------------------------------------------------------------


@pytest.mark.parametrize("route", ["complete", "cancel"])
def test_a_missing_idempotency_key_beats_a_malformed_body(app, route):
    client = app.test_client()
    session_id = _start(client)

    response = client.post(
        f"/sessions/{session_id}/{route}", data=b"{not json",
        headers=_headers(None),
    )

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "idempotency_key_required"


@pytest.mark.parametrize("route", ["complete", "cancel"])
def test_a_malformed_body_beats_an_ungranted_project(app, route):
    """The body is parsed in the route; resolution happens in the service."""
    client = app.test_client()
    session_id = _start(client)

    response = client.post(
        f"/sessions/{session_id}/{route}", data=b"{not json",
        headers=_headers("k", project="project-2"),
    )

    assert response.status_code == 400
    # Both new routes share one loader, so one malformed body has one code.
    assert response.get_json()["error"]["code"] == "invalid_json"


@pytest.mark.parametrize("route", ["complete", "cancel"])
def test_a_valid_body_under_an_ungranted_project_is_a_non_disclosing_404(app, route):
    client = app.test_client()
    session_id = _start(client)

    response = client.post(
        f"/sessions/{session_id}/{route}", json={"summary": "done"},
        headers=_headers("k", project="project-2"),
    )

    assert response.status_code == 404
    assert response.get_json()["error"]["code"] == "lifecycle_not_found"


@pytest.mark.parametrize("route", ["complete", "cancel"])
def test_another_agents_session_is_a_non_disclosing_404(app, route):
    client = app.test_client()
    session_id = _start(client)

    response = client.post(
        f"/sessions/{session_id}/{route}", json={"summary": "done"},
        headers=_headers("k", key="key-2", project="project-2"),
    )

    assert response.status_code == 404
    assert response.get_json()["error"]["code"] == "lifecycle_not_found"


@pytest.mark.parametrize("route", ["complete", "cancel"])
def test_an_unauthenticated_call_reaches_neither_the_body_nor_the_database(app, route):
    response = app.test_client().post(
        f"/sessions/does-not-exist/{route}", data=b"{not json",
    )

    assert response.status_code == 401


@pytest.mark.parametrize("route", ["complete", "cancel"])
def test_the_request_id_is_echoed_on_success_and_on_failure(app, route):
    client = app.test_client()
    session_id = _start(client)
    headers = _headers("k")
    headers["X-Request-ID"] = "rid-explicit"

    ok = client.post(
        f"/sessions/{session_id}/{route}", json={"summary": "done"}, headers=headers,
    )
    bad = client.post(
        f"/sessions/{session_id}/{route}", data=b"{not json", headers=headers,
    )

    assert ok.get_json()["request_id"] == "rid-explicit"
    assert bad.get_json()["request_id"] == "rid-explicit"


# --------------------------------------------------------------------------
# Concurrency. A file-backed DB and one connection per thread, because that is
# the only shape in which BEGIN IMMEDIATE is actually exercised.
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "route, summary", [("complete", "done"), ("cancel", "why")],
)
def test_eight_concurrent_calls_produce_one_transition_and_one_event(
    tmp_path, route, summary,
):
    db_path = str(tmp_path / f"race-{route}.db")
    seed = connect_db(db_path)
    initialize_db(seed)
    provision_project(seed, project_key="project-1", agent_ids=("agent-1",))
    seed.close()

    class _FileCfg(_Cfg):  # pylint: disable=too-few-public-methods
        VOSCUS_DB_PATH = db_path

    starter = create_app(_FileCfg)
    session_id = _start(starter.test_client())

    def finish(_index):
        app = create_app(_FileCfg)
        response = app.test_client().post(
            f"/sessions/{session_id}/{route}", json={"summary": summary},
            headers=_headers("one-key"),
        )
        return response.status_code

    with ThreadPoolExecutor(max_workers=8) as pool:
        codes = list(pool.map(finish, range(8)))

    # Every caller is told the truth: the winner transitioned, the others
    # replayed the same committed outcome. Nobody gets a 409 for asking twice.
    assert set(codes) == {200}, codes
    verify = connect_db(db_path)
    try:
        events = verify.execute(
            """SELECT COUNT(*) AS n FROM audit_log
                WHERE event_type = 'session_completed'""",
        ).fetchone()["n"]
        status = verify.execute(
            "SELECT status FROM sessions WHERE session_id = ?", (session_id,),
        ).fetchone()["status"]
    finally:
        verify.close()
    assert events == 1
    assert status == ("completed" if route == "complete" else "cancelled")
