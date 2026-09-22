"""Dual-mode pagination on the operator Project reads.

`limit`/`offset` is the shipped contract and stays frozen; `pagination=cursor`
selects keyset pagination. The interesting part is the *selector*, because the
obvious signals do not work:

- **absence of `offset` cannot mean cursor mode** — it defaults to `0`, so every
  legacy request looks exactly like a first cursor page;
- **presence of a `cursor` token cannot be the only signal** — the first cursor
  page has no token either.

So the opt-in is explicit, with the token as an implicit second signal. Every
row of that table is pinned below, including the one that matters most: a bare
`GET /projects` must behave exactly as it did before this change.

Both modes walk the **same order**. An endpoint that reordered itself when a
caller switched modes would make the two contracts describe different sequences.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest

from tests.approvals_support import ADMIN_KEY, CURSOR_KEY
from voscus.app import create_app
from voscus.config import Config
from voscus.db import domain_store
from voscus.db.cursor import MAX_CURSOR_TOKEN_BYTES
from voscus.db.lifecycle_service import SessionRunLifecycleService
from voscus.db.project_service import ProjectService
from voscus.domain_model.project import Project


class _Cfg(Config):  # pylint: disable=too-few-public-methods,missing-class-docstring
    TESTING = True
    VOSCUS_ADMIN_KEY = ADMIN_KEY
    VOSCUS_OPERATOR_KEYS = {ADMIN_KEY: "operator-alice"}
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1", "key-2": "agent-2"}
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_CURSOR_SIGNING_KEY = CURSOR_KEY


class _NoKeyCfg(_Cfg):  # pylint: disable=too-few-public-methods,missing-class-docstring
    VOSCUS_CURSOR_SIGNING_KEY = None


def _headers():
    return {"X-Voscus-Admin-Key": ADMIN_KEY}


def _seed_projects(conn, count):
    service = ProjectService(conn)
    ids = []
    for index in range(count):
        project, _ = service.create_project(
            project_key=f"pk-{index:02d}", name=f"Project {index:02d}",
            owner="operator-alice", operation_key=f"op-{index}",
            grant_agent_ids=("agent-1", "agent-2"),
        )
        ids.append(project.project_id)
    conn.commit()
    return ids


@pytest.fixture(name="app")
def _app():
    return create_app(_Cfg)


def _ids(payload, key="projects", field="project_id"):
    return [item[field] for item in payload[key]]


# --- the selector table --------------------------------------------------------

def test_a_bare_request_is_unchanged_legacy_offset_mode(app):
    """The compatibility guarantee: nothing about the old contract moved."""
    _seed_projects(app.config["VOSCUS_DB_SERVICE"].connection, 3)

    payload = app.test_client().get("/projects", headers=_headers()).get_json()

    assert len(payload["projects"]) == 3
    assert "next_cursor" not in payload, "legacy mode must not grow a cursor field"


def test_offset_still_pages_as_before(app):
    _seed_projects(app.config["VOSCUS_DB_SERVICE"].connection, 5)
    client = app.test_client()

    first = client.get("/projects?limit=2&offset=0", headers=_headers()).get_json()
    second = client.get("/projects?limit=2&offset=2", headers=_headers()).get_json()

    assert len(_ids(first)) == 2
    assert not set(_ids(first)) & set(_ids(second))


def test_pagination_cursor_selects_cursor_mode_without_a_token(app):
    """The first cursor page carries no token, so the opt-in must be explicit."""
    _seed_projects(app.config["VOSCUS_DB_SERVICE"].connection, 5)

    payload = app.test_client().get(
        "/projects?pagination=cursor&limit=2", headers=_headers(),
    ).get_json()

    assert len(payload["projects"]) == 2
    assert payload["next_cursor"] is not None


def test_a_token_selects_cursor_mode_implicitly(app):
    _seed_projects(app.config["VOSCUS_DB_SERVICE"].connection, 5)
    client = app.test_client()
    token = client.get(
        "/projects?pagination=cursor&limit=2", headers=_headers(),
    ).get_json()["next_cursor"]

    payload = client.get(f"/projects?limit=2&cursor={token}", headers=_headers())

    assert payload.status_code == 200
    assert payload.get_json()["next_cursor"] is not None


@pytest.mark.parametrize("query", [
    "/projects?pagination=cursor&offset=1",
    "/projects?offset=1&cursor=v1.aaa.bbb",
])
def test_offset_combined_with_cursor_mode_is_refused(app, query):
    """Refused, not silently resolved: exactly one would be honoured."""
    response = app.test_client().get(query, headers=_headers())

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "conflicting_pagination"


def test_cursor_mode_without_a_signing_key_is_unavailable(app):
    response = create_app(_NoKeyCfg).test_client().get(
        "/projects?pagination=cursor", headers=_headers(),
    )

    assert response.status_code == 503
    assert response.get_json()["error"]["code"] == "cursor_signing_unavailable"


def test_legacy_mode_still_works_without_a_signing_key(app):
    """The reason the 503 is scoped to cursor mode.

    A deployment that has not configured a key keeps the endpoint it already
    had, rather than losing it to a feature it never asked for.
    """
    unkeyed = create_app(_NoKeyCfg)
    _seed_projects(unkeyed.config["VOSCUS_DB_SERVICE"].connection, 2)

    response = unkeyed.test_client().get("/projects", headers=_headers())

    assert response.status_code == 200
    assert len(response.get_json()["projects"]) == 2


# --- the two modes agree --------------------------------------------------------

def test_both_modes_return_the_same_projects_in_the_same_order(app):
    """One sequence, two ways of walking it."""
    _seed_projects(app.config["VOSCUS_DB_SERVICE"].connection, 6)
    client = app.test_client()

    by_offset = _ids(client.get("/projects?limit=100", headers=_headers()).get_json())

    by_cursor, token = [], None
    for _ in range(10):
        query = "/projects?pagination=cursor&limit=2" + (f"&cursor={token}" if token else "")
        payload = client.get(query, headers=_headers()).get_json()
        by_cursor.extend(_ids(payload))
        token = payload["next_cursor"]
        if token is None:
            break

    assert by_cursor == by_offset


def test_a_cursor_traversal_returns_every_project_exactly_once(app):
    ids = set(_seed_projects(app.config["VOSCUS_DB_SERVICE"].connection, 7))
    client = app.test_client()

    seen, token = [], None
    for _ in range(20):
        query = "/projects?pagination=cursor&limit=3" + (f"&cursor={token}" if token else "")
        payload = client.get(query, headers=_headers()).get_json()
        seen.extend(_ids(payload))
        token = payload["next_cursor"]
        if token is None:
            break

    assert len(seen) == len(set(seen))
    assert set(seen) == ids


def test_the_response_shape_is_identical_apart_from_the_cursor(app):
    _seed_projects(app.config["VOSCUS_DB_SERVICE"].connection, 2)
    client = app.test_client()

    legacy = client.get("/projects?limit=1", headers=_headers()).get_json()
    cursored = client.get(
        "/projects?pagination=cursor&limit=1", headers=_headers(),
    ).get_json()

    assert set(legacy["projects"][0]) == set(cursored["projects"][0])
    assert {"session_count", "run_count", "action_count"} <= set(
        legacy["projects"][0]
    )


# --- filters ---------------------------------------------------------------------

def test_a_status_filter_narrows_the_cursor_listing(app):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    ids = _seed_projects(conn, 4)
    ProjectService(conn).archive_project(project_id=ids[0], actor_id="operator-alice")
    conn.commit()
    client = app.test_client()

    archived = client.get(
        "/projects?pagination=cursor&status=archived", headers=_headers(),
    ).get_json()
    active = client.get(
        "/projects?pagination=cursor&status=active", headers=_headers(),
    ).get_json()

    assert _ids(archived) == [ids[0]]
    assert ids[0] not in _ids(active)
    assert len(_ids(active)) == 3


def test_an_unknown_filter_is_refused_in_cursor_mode(app):
    response = app.test_client().get(
        "/projects?pagination=cursor&colour=blue", headers=_headers(),
    )

    assert response.status_code == 400


def test_a_known_but_unsupported_filter_has_its_documented_code(app):
    response = app.test_client().get(
        "/projects?pagination=cursor&activity_from=2026-01-01T00:00:00Z",
        headers=_headers(),
    )

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "unsupported_filter"


@pytest.mark.parametrize("limit", [0, 201])
@pytest.mark.parametrize("mode", ["", "pagination=cursor&"])
def test_invalid_page_sizes_have_one_code_in_both_modes(app, mode, limit):
    response = app.test_client().get(
        f"/projects?{mode}limit={limit}", headers=_headers(),
    )

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_pagination"


def test_an_oversized_cursor_has_the_cursor_error_code(app):
    token = "x" * (MAX_CURSOR_TOKEN_BYTES + 1)
    response = app.test_client().get(
        f"/projects?cursor={token}", headers=_headers(),
    )

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_cursor"


@pytest.mark.parametrize("filter_name", ["status", "created_from", "created_to"])
def test_project_filters_require_cursor_mode(app, filter_name):
    value = "active" if filter_name == "status" else "2026-01-01T00:00:00Z"
    response = app.test_client().get(
        f"/projects?{filter_name}={value}", headers=_headers(),
    )

    assert response.status_code == 400
    assert response.get_json()["error"] == {
        "code": "invalid_request",
        "message": "status, created_from and created_to require pagination=cursor",
    }


def test_project_date_ranges_are_inclusive_and_combine_with_status(app):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    instant = datetime(2026, 4, 5, 12, 30, tzinfo=UTC)
    active = Project(name="At boundary", created_at=instant, updated_at=instant)
    archived = Project(
        name="Archived boundary", status="archived", created_at=instant,
        updated_at=instant,
    )
    domain_store.insert_project(conn, active)
    domain_store.insert_project(conn, archived)
    conn.commit()

    query = (
        "/projects?pagination=cursor&status=active"
        "&created_from=2026-04-05T12:30:00Z&created_to=2026-04-05T12:30:00Z"
    )
    payload = app.test_client().get(query, headers=_headers()).get_json()

    assert _ids(payload) == [active.project_id]


@pytest.mark.parametrize("query", [
    "created_from=2026-02-01T00:00:00Z&created_to=2026-01-01T00:00:00Z",
    "created_from=not-a-date",
])
def test_invalid_project_date_ranges_are_refused(app, query):
    response = app.test_client().get(
        f"/projects?pagination=cursor&{query}", headers=_headers(),
    )

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request"


def test_equal_created_at_values_traverse_exactly_once(app):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    instant = datetime(2026, 5, 1, tzinfo=UTC)
    expected = []
    for index in range(7):
        project = Project(
            project_id=str(uuid4()), name=f"Tie {index}",
            created_at=instant, updated_at=instant,
        )
        domain_store.insert_project(conn, project)
        expected.append(project.project_id)
    conn.commit()
    client = app.test_client()

    seen, token = [], None
    while True:
        suffix = f"&cursor={token}" if token else ""
        payload = client.get(
            f"/projects?pagination=cursor&limit=2{suffix}", headers=_headers(),
        ).get_json()
        seen.extend(_ids(payload))
        token = payload["next_cursor"]
        if token is None:
            break

    assert seen == sorted(expected)


def test_a_cursor_replayed_under_a_different_filter_is_refused(app):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    _seed_projects(conn, 5)
    client = app.test_client()
    token = client.get(
        "/projects?pagination=cursor&limit=2", headers=_headers(),
    ).get_json()["next_cursor"]

    response = client.get(
        f"/projects?limit=2&status=archived&cursor={token}", headers=_headers(),
    )

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_cursor"


# --- project sessions ------------------------------------------------------------

def _seed_sessions(conn, project_key, count, *, agent="agent-1"):
    service = SessionRunLifecycleService(conn)
    made = []
    for index in range(count):
        session, _ = service.start_session(
            agent_id=agent, project_scope=project_key, agent_name=agent,
            metadata={}, operation_key=f"s-{agent}-{index}",
        )
        made.append(session.session_id)
    conn.commit()
    return made


def test_the_project_sessions_listing_is_dual_mode(app):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    project_ids = _seed_projects(conn, 1)
    _seed_sessions(conn, "pk-00", 5)
    client = app.test_client()
    base = f"/projects/{project_ids[0]}/sessions"

    legacy = client.get(f"{base}?limit=100", headers=_headers()).get_json()
    cursored = client.get(f"{base}?pagination=cursor&limit=100", headers=_headers()).get_json()

    assert _ids(legacy, "sessions", "session_id") == _ids(cursored, "sessions", "session_id")
    assert "next_cursor" not in legacy


def test_the_operator_session_listing_spans_agents(app):
    """The read no agent credential can perform, still Project-wide under cursors."""
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    project_ids = _seed_projects(conn, 1)
    _seed_sessions(conn, "pk-00", 2, agent="agent-1")
    _seed_sessions(conn, "pk-00", 2, agent="agent-2")

    payload = app.test_client().get(
        f"/projects/{project_ids[0]}/sessions?pagination=cursor&limit=100",
        headers=_headers(),
    ).get_json()

    owners = {item["owner_agent_id"] for item in payload["sessions"]}
    assert owners == {"agent-1", "agent-2"}


def test_an_agent_filter_narrows_the_operator_session_listing(app):
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    project_ids = _seed_projects(conn, 1)
    _seed_sessions(conn, "pk-00", 2, agent="agent-1")
    _seed_sessions(conn, "pk-00", 3, agent="agent-2")

    payload = app.test_client().get(
        f"/projects/{project_ids[0]}/sessions?pagination=cursor&agent_id=agent-2&limit=100",
        headers=_headers(),
    ).get_json()

    assert {item["owner_agent_id"] for item in payload["sessions"]} == {"agent-2"}
    assert len(payload["sessions"]) == 3


def test_a_session_cursor_cannot_resume_another_projects_listing(app):
    """The Project is part of the query's identity, so the scope binding rejects it."""
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    project_ids = _seed_projects(conn, 2)
    _seed_sessions(conn, "pk-00", 4)
    _seed_sessions(conn, "pk-01", 4, agent="agent-2")
    client = app.test_client()

    token = client.get(
        f"/projects/{project_ids[0]}/sessions?pagination=cursor&limit=2",
        headers=_headers(),
    ).get_json()["next_cursor"]
    response = client.get(
        f"/projects/{project_ids[1]}/sessions?limit=2&cursor={token}", headers=_headers(),
    )

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_cursor"


def test_an_unknown_project_is_404_before_an_empty_page(app):
    """A missing Project must not read as "exists, no sessions"."""
    response = app.test_client().get(
        "/projects/no-such-project/sessions?pagination=cursor", headers=_headers(),
    )

    assert response.status_code == 404
    assert response.get_json()["error"]["code"] == "project_not_found"
