"""Agent-scoped Session and Run listings.

The point of these endpoints is that they are **narrower** than the operator
ones, so almost every test here is about what a caller cannot see. Two
independent dimensions have to hold at once — Project membership and agent
ownership — and neither implies the other, so both are exercised separately:
another agent inside the same Project, and the same agent in another Project.

Two defenses are tested independently, because either alone would be enough to
make a naive test pass:

1. the **cursor scope binding** rejects agent B's use of agent A's token before
   any SQL runs;
2. the **ownership predicate** would have excluded those rows anyway.

A test that only checked (1) would still pass with the predicate deleted.
"""

from __future__ import annotations

import pytest

from tests.approvals_support import ADMIN_KEY, CURSOR_KEY
from tests.project_provisioning import provision_for_app
from tests.query_count_support import assert_query_count_is_independent_of_page_size
from voscus.app import create_app
from voscus.config import Config


class _Cfg(Config):  # pylint: disable=too-few-public-methods,missing-class-docstring
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1", "key-2": "agent-2"}
    VOSCUS_ADMIN_KEY = ADMIN_KEY
    VOSCUS_OPERATOR_KEYS = {ADMIN_KEY: "operator-alice"}
    VOSCUS_CURSOR_SIGNING_KEY = CURSOR_KEY


class _NoKeyCfg(_Cfg):  # pylint: disable=too-few-public-methods,missing-class-docstring
    VOSCUS_CURSOR_SIGNING_KEY = None


def _headers(key="key-1", project="alpha", operation_key=None):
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


def _make_session(client, *, key="key-1", project="alpha", tag="s"):
    return client.post(
        "/sessions", json={"agent_name": "codex"},
        headers=_headers(key, project, f"op-{project}-{key}-{tag}"),
    ).get_json()["session_id"]


def _make_run(client, session_id, *, key="key-1", project="alpha", tag="r"):
    return client.post(
        f"/sessions/{session_id}/runs", json={"objective": "work"},
        headers=_headers(key, project, f"op-{project}-{key}-{tag}"),
    ).get_json()["run_id"]


def _ids(payload, key, field):
    return [item[field] for item in payload[key]]


# --- scope: both dimensions, separately ---------------------------------------

def test_a_listing_excludes_another_agents_sessions_in_the_same_project(app):
    """The agent-ownership dimension, with Project held constant."""
    client = app.test_client()
    mine = _make_session(client, key="key-1", tag="a")
    theirs = _make_session(client, key="key-2", tag="b")

    payload = client.get("/sessions", headers=_headers("key-1")).get_json()

    assert mine in _ids(payload, "sessions", "session_id")
    assert theirs not in _ids(payload, "sessions", "session_id")


def test_a_listing_excludes_the_same_agents_sessions_in_another_project(app):
    """The Project dimension, with agent held constant."""
    client = app.test_client()
    in_alpha = _make_session(client, project="alpha", tag="a")
    in_beta = _make_session(client, project="beta", tag="b")

    payload = client.get("/sessions", headers=_headers(project="alpha")).get_json()

    assert in_alpha in _ids(payload, "sessions", "session_id")
    assert in_beta not in _ids(payload, "sessions", "session_id")


def test_a_run_listing_excludes_another_agents_runs(app):
    client = app.test_client()
    mine = _make_run(client, _make_session(client, tag="a"), tag="a")
    theirs = _make_run(
        client, _make_session(client, key="key-2", tag="b"), key="key-2", tag="b",
    )

    payload = client.get("/runs", headers=_headers("key-1")).get_json()

    assert mine in _ids(payload, "runs", "run_id")
    assert theirs not in _ids(payload, "runs", "run_id")


def test_a_run_listing_excludes_the_same_agents_runs_in_another_project(app):
    """The Project dimension on the RUN path, with agent held constant.

    Tested separately from the Session equivalent: the two listings build their
    predicates independently, so one can lose a clause while the other keeps it.
    """
    client = app.test_client()
    in_alpha = _make_run(
        client, _make_session(client, project="alpha", tag="a"),
        project="alpha", tag="a",
    )
    in_beta = _make_run(
        client, _make_session(client, project="beta", tag="b"),
        project="beta", tag="b",
    )

    payload = client.get("/runs?limit=100", headers=_headers(project="alpha")).get_json()

    assert in_alpha in _ids(payload, "runs", "run_id")
    assert in_beta not in _ids(payload, "runs", "run_id")


def test_a_run_listing_excludes_another_agents_runs_in_the_same_project(app):
    """The agent dimension on the RUN path, with Project held constant."""
    client = app.test_client()
    mine = _make_run(client, _make_session(client, key="key-1", tag="a"), tag="a")
    theirs = _make_run(
        client, _make_session(client, key="key-2", tag="b"), key="key-2", tag="b",
    )

    payload = client.get("/runs?limit=100", headers=_headers("key-1")).get_json()

    assert mine in _ids(payload, "runs", "run_id")
    assert theirs not in _ids(payload, "runs", "run_id")


def test_filtering_by_another_agents_session_returns_nothing(app):
    """``session_id`` is a filter, never the authorization.

    Naming another agent's Session must not widen the read -- the ownership
    predicate still applies, so the result is empty rather than theirs.
    """
    client = app.test_client()
    theirs = _make_session(client, key="key-2", tag="b")
    _make_run(client, theirs, key="key-2", tag="b")

    payload = client.get(
        f"/runs?session_id={theirs}", headers=_headers("key-1"),
    ).get_json()

    assert payload["runs"] == []


def test_an_unknown_project_key_is_non_disclosing(app):
    """Same 404 whether the Project is absent or merely not granted."""
    absent = app.test_client().get("/sessions", headers=_headers(project="nope"))
    ungranted = app.test_client().get("/sessions", headers=_headers("key-2", "beta"))

    assert absent.status_code == ungranted.status_code == 404
    assert absent.get_json()["error"]["code"] == ungranted.get_json()["error"]["code"]


def test_the_nested_run_listing_hides_another_agents_session(app):
    """404, not an empty list: an empty page would confirm the Session exists."""
    client = app.test_client()
    theirs = _make_session(client, key="key-2", tag="b")

    response = client.get(f"/sessions/{theirs}/runs", headers=_headers("key-1"))

    assert response.status_code == 404


# --- cursors: two independent defenses ----------------------------------------

def test_another_agents_cursor_is_rejected_before_any_query(app):
    """Defense 1: the scope fingerprint binds the resolved identity."""
    client = app.test_client()
    for index in range(3):
        _make_session(client, key="key-1", tag=f"a{index}")
    token = client.get(
        "/sessions?limit=1", headers=_headers("key-1"),
    ).get_json()["next_cursor"]

    response = client.get(f"/sessions?limit=1&cursor={token}", headers=_headers("key-2"))

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_cursor"


def test_the_ownership_predicate_would_have_excluded_those_rows_anyway(app):
    """Defense 2, tested separately so defense 1 cannot mask its absence."""
    client = app.test_client()
    for index in range(3):
        _make_session(client, key="key-1", tag=f"a{index}")

    payload = client.get("/sessions?limit=100", headers=_headers("key-2")).get_json()

    assert payload["sessions"] == []


def test_a_cursor_from_another_project_is_rejected(app):
    client = app.test_client()
    for index in range(3):
        _make_session(client, project="alpha", tag=f"a{index}")
    token = client.get(
        "/sessions?limit=1", headers=_headers(project="alpha"),
    ).get_json()["next_cursor"]

    response = client.get(
        f"/sessions?limit=1&cursor={token}", headers=_headers(project="beta"),
    )

    assert response.status_code == 400


def test_a_session_cursor_cannot_resume_a_run_listing(app):
    client = app.test_client()
    for index in range(3):
        _make_session(client, tag=f"a{index}")
    token = client.get("/sessions?limit=1", headers=_headers()).get_json()["next_cursor"]

    response = client.get(f"/runs?limit=1&cursor={token}", headers=_headers())

    assert response.status_code == 400


# --- traversal ------------------------------------------------------------------

def _seed_for(client, endpoint, count):
    """Create ``count`` rows reachable from ``endpoint``."""
    if endpoint == "sessions":
        for index in range(count):
            _make_session(client, tag=f"a{index}")
        return
    session = _make_session(client, tag="host")
    for index in range(count):
        _make_run(client, session, tag=f"r{index}")


# Parametrized across BOTH listings on purpose: the two build their queries
# independently, so covering one leaves the other's over-fetch unguarded.
@pytest.mark.parametrize("endpoint", ["sessions", "runs"])
def test_a_full_page_still_offers_the_next_one(app, endpoint):
    """The over-fetch, tested by its real failure mode: silent truncation.

    One extra row is fetched so "is there more?" is answered by evidence. Without
    it, a query that fills the page looks identical to one that exhausted the
    results, so the listing reports no next page and every remaining row becomes
    unreachable -- data loss a caller cannot distinguish from an empty tail.

    Both listings are covered because they build their queries independently.
    """
    client = app.test_client()
    _seed_for(client, endpoint, 5)

    payload = client.get(f"/{endpoint}?limit=3", headers=_headers()).get_json()

    assert len(payload[endpoint]) == 3
    assert payload["next_cursor"] is not None, "the remaining rows are unreachable"


@pytest.mark.parametrize("endpoint", ["sessions", "runs"])
def test_a_traversal_returns_every_row_exactly_once(app, endpoint):
    """The end-to-end form: nothing lost, nothing repeated."""
    client = app.test_client()
    _seed_for(client, endpoint, 7)
    field = "session_id" if endpoint == "sessions" else "run_id"
    expected = set(_ids(
        client.get(f"/{endpoint}?limit=100", headers=_headers()).get_json(),
        endpoint, field,
    ))
    assert len(expected) == 7

    seen, token = [], None
    for _ in range(20):
        query = f"/{endpoint}?limit=2" + (f"&cursor={token}" if token else "")
        payload = client.get(query, headers=_headers()).get_json()
        seen.extend(_ids(payload, endpoint, field))
        token = payload["next_cursor"]
        if token is None:
            break

    assert len(seen) == len(set(seen)), "a row was returned twice"
    assert set(seen) == expected, "the traversal lost rows"


@pytest.mark.parametrize("endpoint", ["sessions", "runs"])
def test_a_page_holding_every_row_advertises_no_next_page(app, endpoint):
    """The converse: no cursor may point at an empty page."""
    client = app.test_client()
    _seed_for(client, endpoint, 4)

    payload = client.get(f"/{endpoint}?limit=4", headers=_headers()).get_json()

    assert len(payload[endpoint]) == 4
    assert payload["next_cursor"] is None


@pytest.mark.parametrize("endpoint", ["sessions", "runs"])
def test_every_advertised_page_has_something_in_it(app, endpoint):
    client = app.test_client()
    _seed_for(client, endpoint, 5)

    token = client.get(f"/{endpoint}?limit=2", headers=_headers()).get_json()["next_cursor"]
    while token is not None:
        payload = client.get(
            f"/{endpoint}?limit=2&cursor={token}", headers=_headers(),
        ).get_json()
        assert payload[endpoint], "a cursor pointed at an empty page"
        token = payload["next_cursor"]


def test_the_nested_run_listing_pages_without_losing_rows(app):
    """The third list surface shares the Run query, so it inherits the guarantee."""
    client = app.test_client()
    session = _make_session(client, tag="nested")
    expected = {_make_run(client, session, tag=f"n{index}") for index in range(5)}

    seen, token = [], None
    for _ in range(20):
        query = f"/sessions/{session}/runs?limit=2" + (f"&cursor={token}" if token else "")
        payload = client.get(query, headers=_headers()).get_json()
        seen.extend(_ids(payload, "runs", "run_id"))
        token = payload["next_cursor"]
        if token is None:
            break

    assert set(seen) == expected
    assert len(seen) == len(set(seen))


def test_runs_are_returned_newest_first(app):
    """Runs descend; Sessions ascend. Both are pinned so neither drifts."""
    client = app.test_client()
    session = _make_session(client, tag="a")
    made = [_make_run(client, session, tag=f"r{i}") for i in range(4)]

    listed = _ids(
        client.get("/runs?limit=100", headers=_headers()).get_json(), "runs", "run_id",
    )

    assert listed == list(reversed(made))


def test_sessions_are_returned_oldest_first(app):
    client = app.test_client()
    made = [_make_session(client, tag=f"a{i}") for i in range(4)]

    listed = _ids(
        client.get("/sessions?limit=100", headers=_headers()).get_json(),
        "sessions", "session_id",
    )

    assert listed == made


# --- filters and bodies ---------------------------------------------------------

def test_a_status_filter_narrows_the_listing(app):
    client = app.test_client()
    open_session = _make_session(client, tag="a")
    done = _make_session(client, tag="b")
    client.patch(
        f"/sessions/{done}", json={"status": "completed"},
        headers=_headers(operation_key="op-complete"),
    )

    completed = client.get(
        "/sessions?status=completed", headers=_headers(),
    ).get_json()
    active = client.get("/sessions?status=active", headers=_headers()).get_json()

    assert _ids(completed, "sessions", "session_id") == [done]
    assert _ids(active, "sessions", "session_id") == [open_session]


def test_an_activity_filter_is_refused_as_unsupported(app):
    response = app.test_client().get(
        "/sessions?activity_from=2026-01-01T00:00:00Z", headers=_headers(),
    )

    assert response.status_code == 400
    assert "not supported" in response.get_json()["error"]["message"]


def test_offset_pagination_is_refused_on_the_new_endpoints(app):
    """New surfaces are cursor-only; there is no offset contract to preserve."""
    response = app.test_client().get("/sessions?offset=2", headers=_headers())

    assert response.status_code == 400


def test_a_list_item_carries_trusted_last_activity(app):
    client = app.test_client()
    _make_run(client, _make_session(client, tag="a"), tag="a")

    payload = client.get("/runs", headers=_headers()).get_json()

    assert payload["runs"][0]["last_activity_at"].endswith("+00:00")


def test_every_timestamp_uses_the_canonical_utc_form(app):
    client = app.test_client()
    _make_run(client, _make_session(client, tag="a"), tag="a")

    payload = client.get("/runs", headers=_headers()).get_json()
    item = payload["runs"][0]

    for field in ("started_at", "last_activity_at"):
        assert item[field] is not None and item[field].endswith("+00:00")


def test_cursor_mode_without_a_signing_key_is_unavailable():
    app = create_app(_NoKeyCfg)
    provision_for_app(app, project_key="alpha", agent_ids=("agent-1",))

    response = app.test_client().get("/sessions", headers=_headers())

    assert response.status_code == 503
    assert response.get_json()["error"]["code"] == "cursor_signing_unavailable"


# --- bounded cost ----------------------------------------------------------------

def test_the_listing_cost_does_not_grow_with_the_page(app):
    """`last_activity_at` is batched; deriving it per row would be ~6 queries each."""
    client = app.test_client()
    session = _make_session(client, tag="a")
    for index in range(10):
        _make_run(client, session, tag=f"r{index}")
    conn = app.config["VOSCUS_DB_SERVICE"].connection

    assert_query_count_is_independent_of_page_size(
        conn,
        small=lambda: client.get("/runs?limit=1", headers=_headers()),
        large=lambda: client.get("/runs?limit=10", headers=_headers()),
        label="GET /runs",
    )


def test_the_listing_writes_nothing(app):
    client = app.test_client()
    _make_run(client, _make_session(client, tag="a"), tag="a")
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    before = conn.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"]

    client.get("/runs", headers=_headers())
    client.get("/sessions", headers=_headers())

    assert conn.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"] == before
