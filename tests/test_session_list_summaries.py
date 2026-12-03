"""``GET /sessions`` carries a child summary, scoped to the caller.

Two contracts sit side by side here and are deliberately NOT the same:

* the **counts** are a visibility number -- what this agent may see -- so every
  one of them carries the agent predicate;
* ``last_activity_at`` is an **entity** fact covering all trusted work on the
  Session, whoever did it, which is what lets the operator surfaces report the
  same instant.

A test that asserted only the counts would pass while those two silently
converged, so the cross-agent case below asserts both at once.
"""

from __future__ import annotations

from urllib.parse import quote

import pytest

from tests.approvals_support import CURSOR_KEY
from tests.project_provisioning import provision_for_app
from tests.session_child_support import (
    insert_action,
    insert_decision,
    insert_execution,
    insert_run_row,
    insert_session_row,
    project_id_for,
)
from voscus.app import create_app
from voscus.config import Config
from voscus.db.listing import SessionQuery
from voscus.db.lifecycle_service import SessionRunLifecycleService


class _Cfg(Config):  # pylint: disable=too-few-public-methods,missing-class-docstring
    TESTING = True
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1", "key-2": "agent-2"}
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_CURSOR_SIGNING_KEY = CURSOR_KEY


@pytest.fixture(name="app")
def _app():
    app = create_app(_Cfg)
    provision_for_app(app, project_key="project-1", agent_ids=("agent-1", "agent-2"))
    provision_for_app(app, project_key="project-2", agent_ids=("agent-1",))
    return app


def _headers(operation_key="op-1", *, key="key-1", project="project-1"):
    headers = {"X-Voscus-API-Key": key, "X-Voscus-Project-Key": project}
    if operation_key is not None:
        headers["Idempotency-Key"] = operation_key
    return headers


def _conn(app):
    return app.config["VOSCUS_DB_SERVICE"].connection


def _start(client, *, operation_key, key="key-1", project="project-1"):
    return client.post(
        "/sessions", json={"agent_name": "codex"},
        headers=_headers(operation_key, key=key, project=project),
    ).get_json()["session_id"]


def _start_run(client, session_id, *, operation_key, objective="work"):
    return client.post(
        f"/sessions/{session_id}/runs", json={"objective": objective},
        headers=_headers(operation_key),
    ).get_json()["run_id"]


def _list(client, *, key="key-1", project="project-1", query=""):
    return client.get(
        f"/sessions{query}", headers=_headers(None, key=key, project=project),
    )


def _entry(payload, session_id):
    return next(
        item for item in payload["sessions"] if item["session_id"] == session_id
    )


# --------------------------------------------------------------------------
# The zero case, which must be zeros rather than absences.
# --------------------------------------------------------------------------


def test_a_session_with_no_children_reports_zeros_and_no_active_run(app):
    client = app.test_client()
    session_id = _start(client, operation_key="s1")

    entry = _entry(_list(client).get_json(), session_id)

    assert entry["run_count"] == 0
    assert entry["active_run_count"] == 0
    assert entry["action_count"] == 0
    assert entry["decision_count"] == 0
    assert entry["execution_count"] == 0
    assert entry["active_run"] is None
    # Open, so no outcome has been declared by anyone.
    assert entry["final_outcome"] is None


def test_the_existing_fields_are_unchanged(app):
    """Additive means additive: nothing that was there has moved."""
    client = app.test_client()
    session_id = _start(client, operation_key="s1")

    entry = _entry(_list(client).get_json(), session_id)

    assert set(entry) == {
        "session_id", "status", "started_at", "completed_at", "last_activity_at",
        "failure_code", "failure_summary", "summary",
        "run_count", "active_run_count", "action_count", "decision_count",
        "execution_count", "final_outcome", "active_run",
    }


# --------------------------------------------------------------------------
# Counts over a mixed tree.
# --------------------------------------------------------------------------


def test_the_counts_match_the_children_that_exist(app):
    client = app.test_client()
    session_id = _start(client, operation_key="s1")
    open_run = _start_run(client, session_id, operation_key="r1")
    closed_run = _start_run(client, session_id, operation_key="r2")
    client.patch(
        f"/runs/{closed_run}", json={"status": "succeeded"}, headers=_headers("fr"),
    )
    conn = _conn(app)
    project_id = project_id_for(conn, "project-1")
    for _ in range(3):
        action_id = insert_action(
            conn, project_id=project_id, session_id=session_id, run_id=open_run,
        )
        decision_id = insert_decision(
            conn, action_id=action_id, project_id=project_id,
            session_id=session_id, run_id=open_run,
        )
        insert_execution(
            conn, action_id=action_id, decision_id=decision_id,
            project_id=project_id, status="succeeded",
        )

    entry = _entry(_list(client).get_json(), session_id)

    assert entry["run_count"] == 2
    assert entry["active_run_count"] == 1
    assert entry["action_count"] == 3
    assert entry["decision_count"] == 3
    assert entry["execution_count"] == 3


def test_an_execution_reachable_by_both_paths_counts_once(app):
    """Direct linkage and Action ancestry overlap; a UNION, not a UNION ALL."""
    client = app.test_client()
    session_id = _start(client, operation_key="s1")
    run_id = _start_run(client, session_id, operation_key="r1")
    conn = _conn(app)
    project_id = project_id_for(conn, "project-1")
    action_id = insert_action(
        conn, project_id=project_id, session_id=session_id, run_id=run_id,
    )
    decision_id = insert_decision(
        conn, action_id=action_id, project_id=project_id,
        session_id=session_id, run_id=run_id,
    )
    insert_execution(
        conn, action_id=action_id, decision_id=decision_id, project_id=project_id,
        # Both the direct column AND the Action path reach this Session.
        session_id=session_id, run_id=run_id, status="succeeded",
    )

    assert _entry(_list(client).get_json(), session_id)["execution_count"] == 1


def test_an_execution_carrying_only_a_project_id_still_counts(app):
    """The ordinary HTTP shape: session_id and run_id are both NULL."""
    client = app.test_client()
    session_id = _start(client, operation_key="s1")
    run_id = _start_run(client, session_id, operation_key="r1")
    conn = _conn(app)
    project_id = project_id_for(conn, "project-1")
    action_id = insert_action(
        conn, project_id=project_id, session_id=session_id, run_id=run_id,
    )
    decision_id = insert_decision(
        conn, action_id=action_id, project_id=project_id,
        session_id=session_id, run_id=run_id,
    )
    insert_execution(
        conn, action_id=action_id, decision_id=decision_id,
        project_id=project_id, status="succeeded",
    )

    assert _entry(_list(client).get_json(), session_id)["execution_count"] == 1


# --------------------------------------------------------------------------
# Scoping: whose children these are.
# --------------------------------------------------------------------------


def test_another_agents_children_are_not_counted_but_do_count_as_activity(app):
    """The one test that pins both rules at once, because they differ.

    A second agent's Run and Action are linked into this Session. The counts
    must ignore them -- they are not this caller's records -- while
    ``last_activity_at`` must not, because it is an entity fact that the
    operator surfaces read through the same derivation.
    """
    client = app.test_client()
    session_id = _start(client, operation_key="s1")
    conn = _conn(app)
    project_id = project_id_for(conn, "project-1")
    before = _entry(_list(client).get_json(), session_id)["last_activity_at"]

    foreign_run = insert_run_row(
        conn, project_id=project_id, session_id=session_id,
        owner_agent_id="agent-2", created_at="2099-06-01 00:00:00",
    )
    foreign_action = insert_action(
        conn, project_id=project_id, session_id=session_id, run_id=foreign_run,
        agent_id="agent-2", created_at="2099-06-01 00:00:00",
    )
    insert_decision(
        conn, action_id=foreign_action, project_id=project_id,
        session_id=session_id, run_id=foreign_run, created_at="2099-06-01 00:00:00",
    )

    entry = _entry(_list(client).get_json(), session_id)

    assert entry["run_count"] == 0
    assert entry["action_count"] == 0
    assert entry["decision_count"] == 0
    assert entry["active_run"] is None
    assert entry["last_activity_at"] != before
    assert entry["last_activity_at"].startswith("2099-06-01")


def test_an_ownerless_legacy_run_is_not_counted(app):
    client = app.test_client()
    session_id = _start(client, operation_key="s1")
    conn = _conn(app)
    insert_run_row(
        conn, project_id=project_id_for(conn, "project-1"), session_id=session_id,
        owner_agent_id=None,
    )

    entry = _entry(_list(client).get_json(), session_id)

    assert entry["run_count"] == 0
    assert entry["active_run"] is None


def test_another_agents_session_is_not_in_the_listing_at_all(app):
    client = app.test_client()
    mine = _start(client, operation_key="s1")
    theirs = _start(client, operation_key="s2", key="key-2")

    ids = [item["session_id"] for item in _list(client).get_json()["sessions"]]

    assert mine in ids
    assert theirs not in ids


# --------------------------------------------------------------------------
# The representative open Run.
# --------------------------------------------------------------------------


def test_the_active_run_is_the_newest_open_one_and_plurality_is_reported(app):
    client = app.test_client()
    session_id = _start(client, operation_key="s1")
    conn = _conn(app)
    project_id = project_id_for(conn, "project-1")
    insert_run_row(
        conn, project_id=project_id, session_id=session_id,
        created_at="2099-01-01 00:00:00", run_id="run-older", objective="older",
    )
    insert_run_row(
        conn, project_id=project_id, session_id=session_id,
        created_at="2099-03-01 00:00:00", run_id="run-newer", objective="newer",
    )

    entry = _entry(_list(client).get_json(), session_id)

    assert entry["active_run_count"] == 2
    assert entry["active_run"]["run_id"] == "run-newer"
    assert entry["active_run"]["objective"] == "newer"


def test_equal_created_at_is_broken_by_the_run_id(app):
    """Deterministic, not incidental: the tiebreak is DESC on run_id."""
    client = app.test_client()
    session_id = _start(client, operation_key="s1")
    conn = _conn(app)
    project_id = project_id_for(conn, "project-1")
    for run_id in ("run-aaa", "run-zzz", "run-mmm"):
        insert_run_row(
            conn, project_id=project_id, session_id=session_id,
            created_at="2099-02-02 02:02:02", run_id=run_id,
        )

    entry = _entry(_list(client).get_json(), session_id)

    assert entry["active_run"]["run_id"] == "run-zzz"


def test_the_active_run_carries_every_documented_key(app):
    client = app.test_client()
    session_id = _start(client, operation_key="s1")
    run_id = _start_run(client, session_id, operation_key="r1")

    active = _entry(_list(client).get_json(), session_id)["active_run"]

    assert set(active) == {
        "run_id", "status", "objective", "started_at", "last_activity_at",
    }
    assert active["run_id"] == run_id
    assert active["status"] == "running"
    assert active["started_at"] is not None
    # Derived from the same helper the Run detail route uses.
    assert active["last_activity_at"] is not None


def test_a_reserved_pending_run_reports_a_null_start(app):
    """PENDING is a legal compatibility value with no started_at."""
    client = app.test_client()
    session_id = _start(client, operation_key="s1")
    conn = _conn(app)
    insert_run_row(
        conn, project_id=project_id_for(conn, "project-1"), session_id=session_id,
        status="pending", started_at=None,
    )

    active = _entry(_list(client).get_json(), session_id)["active_run"]

    assert active["status"] == "pending"
    assert active["started_at"] is None


def test_closing_every_run_clears_the_active_run(app):
    client = app.test_client()
    session_id = _start(client, operation_key="s1")
    run_id = _start_run(client, session_id, operation_key="r1")
    client.patch(
        f"/runs/{run_id}", json={"status": "succeeded"}, headers=_headers("fr"),
    )

    entry = _entry(_list(client).get_json(), session_id)

    assert entry["active_run"] is None
    assert entry["active_run_count"] == 0
    assert entry["run_count"] == 1


# --------------------------------------------------------------------------
# final_outcome.
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "status, summary",
    [
        ("completed", None), ("failed", "broke"),
        ("cancelled", "stopped"), ("expired", None),
    ],
)
def test_final_outcome_is_the_sessions_own_terminal_status(app, status, summary):
    client = app.test_client()
    session_id = _start(client, operation_key="s1")
    body = {"status": status}
    if summary is not None:
        body["summary"] = summary
    client.patch(f"/sessions/{session_id}", json=body, headers=_headers("finish"))

    entry = _entry(_list(client).get_json(), session_id)

    assert entry["final_outcome"] == status
    assert entry["status"] == status


def test_final_outcome_is_never_inferred_from_the_children(app):
    """Every Run succeeded; nobody declared the Session complete."""
    client = app.test_client()
    session_id = _start(client, operation_key="s1")
    run_id = _start_run(client, session_id, operation_key="r1")
    client.patch(
        f"/runs/{run_id}", json={"status": "succeeded"}, headers=_headers("fr"),
    )

    assert _entry(_list(client).get_json(), session_id)["final_outcome"] is None


# --------------------------------------------------------------------------
# The new fields belong to the LIST body only.
# --------------------------------------------------------------------------


_SUMMARY_KEYS = {
    "run_count", "active_run_count", "action_count", "decision_count",
    "execution_count", "final_outcome", "active_run",
}


def test_no_other_session_body_grew_these_fields(app):
    client = app.test_client()
    created = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers("s1"),
    )
    session_id = created.get_json()["session_id"]
    fetched = client.get(
        f"/sessions/{session_id}", headers=_headers(None),
    )
    patched = client.patch(
        f"/sessions/{session_id}", json={"status": "completed"},
        headers=_headers("finish"),
    )

    for response in (created, fetched, patched):
        assert not _SUMMARY_KEYS & set(response.get_json()), response.get_json()


# --------------------------------------------------------------------------
# The agent_id filter.
# --------------------------------------------------------------------------


def test_naming_your_own_agent_id_changes_nothing(app):
    client = app.test_client()
    session_id = _start(client, operation_key="s1")

    response = _list(client, query="?agent_id=agent-1")

    assert response.status_code == 200
    assert [item["session_id"] for item in response.get_json()["sessions"]] == [session_id]


def test_naming_another_agent_is_refused_rather_than_ignored(app):
    client = app.test_client()
    _start(client, operation_key="s1")

    response = _list(client, query="?agent_id=agent-2")

    assert response.status_code == 400
    body = response.get_json()
    assert body["error"]["code"] == "invalid_request"
    assert "agent_id" in body["error"]["message"]


def test_the_service_refuses_it_too(app):
    """The check lives on the public service method, not only in the route.

    A caller reaching ``list_sessions_for_agent`` directly must not be able to
    step around the refusal by skipping the HTTP layer.
    """
    conn = _conn(app)
    service = SessionRunLifecycleService(conn)
    project_id = project_id_for(conn, "project-1")

    with pytest.raises(Exception) as excinfo:  # QueryValidationError (a ValueError)
        service.list_sessions_for_agent(
            project_id=project_id, agent_id="agent-1",
            query=SessionQuery.from_params({"agent_id": "agent-2"}),
        )

    assert "agent_id" in str(excinfo.value)


def test_an_ungranted_project_is_a_404_even_with_a_bad_agent_filter(app):
    """Non-disclosure outranks a 400: resolution happens first."""
    client = app.test_client()

    response = _list(client, key="key-2", project="project-2", query="?agent_id=agent-1")

    assert response.status_code == 404
    assert response.get_json()["error"]["code"] == "lifecycle_not_found"


# --------------------------------------------------------------------------
# Filters and traversal, with the summary along for the ride.
# --------------------------------------------------------------------------


def test_the_status_filter_narrows_the_listing(app):
    client = app.test_client()
    open_session = _start(client, operation_key="s1")
    closed_session = _start(client, operation_key="s2")
    client.patch(
        f"/sessions/{closed_session}", json={"status": "completed"},
        headers=_headers("finish"),
    )

    active = [
        item["session_id"]
        for item in _list(client, query="?status=active").get_json()["sessions"]
    ]

    assert active == [open_session]


def test_the_started_range_is_inclusive_at_both_ends(app):
    """Both bounds include their own instant, and neighbours stay out.

    The Sessions are seeded on whole-millisecond instants rather than taken
    from a live ``POST``. Comparison resolution is milliseconds, and the two
    sides get there differently -- ``normalize_instant`` truncates the bound
    while SQLite's ``%f`` rounds the column -- so a bound carrying microseconds
    lands on either side of its own row depending on the digits. That is the
    documented millisecond limit, not something an inclusivity test should be
    sampling at random.
    """
    conn = _conn(app)
    project_id = project_id_for(conn, "project-1")
    earlier = insert_session_row(
        conn, project_id=project_id, started_at="2099-01-01T00:00:00.100+00:00",
    )
    inside = insert_session_row(
        conn, project_id=project_id, started_at="2099-01-01T00:00:00.200+00:00",
    )
    later = insert_session_row(
        conn, project_id=project_id, started_at="2099-01-01T00:00:00.300+00:00",
    )

    # quote(): the canonical form ends in "+00:00", and a raw "+" in a query
    # string decodes to a space -- the bound would be malformed, not inclusive.
    bound = quote("2099-01-01T00:00:00.200+00:00", safe="")
    both_ends = _list(
        app.test_client(), query=f"?started_from={bound}&started_to={bound}",
    )
    from_only = _list(app.test_client(), query=f"?started_from={bound}")

    assert [
        item["session_id"] for item in both_ends.get_json()["sessions"]
    ] == [inside]
    # The lower bound includes its own instant and everything after it.
    assert [
        item["session_id"] for item in from_only.get_json()["sessions"]
    ] == [inside, later]
    assert earlier not in [
        item["session_id"] for item in from_only.get_json()["sessions"]
    ]


def test_a_reversed_range_is_refused(app):
    client = app.test_client()
    _start(client, operation_key="s1")

    response = _list(
        client,
        query="?started_from=2099-01-02T00:00:00%2B00:00"
              "&started_to=2099-01-01T00:00:00%2B00:00",
    )

    assert response.status_code == 400


def test_a_traversal_over_equal_timestamps_loses_and_repeats_nothing(app):
    """Sessions sharing one started_at still page deterministically.

    Seeded at INSERT rather than updated afterwards: migration 041 makes
    ``started_at`` immutable, which is exactly why the tiebreak has to carry
    this case rather than the timestamp being nudged apart.
    """
    client = app.test_client()
    conn = _conn(app)
    project_id = project_id_for(conn, "project-1")
    expected = {
        insert_session_row(
            conn, project_id=project_id, started_at="2099-04-04 04:04:04",
        )
        for _ in range(5)
    }

    seen: list[str] = []
    cursor = None
    for _ in range(10):
        query = "?pagination=cursor&limit=2" + (f"&cursor={cursor}" if cursor else "")
        payload = _list(client, query=query).get_json()
        seen.extend(item["session_id"] for item in payload["sessions"])
        cursor = payload["next_cursor"]
        if cursor is None:
            break

    assert cursor is None
    assert len(seen) == len(set(seen)) == len(expected)
    assert set(seen) == expected


def test_every_page_carries_the_summary(app):
    client = app.test_client()
    for index in range(3):
        session_id = _start(client, operation_key=f"s{index}")
        _start_run(client, session_id, operation_key=f"r{index}")

    payload = _list(client, query="?pagination=cursor&limit=2").get_json()

    assert len(payload["sessions"]) == 2
    for item in payload["sessions"]:
        assert item["run_count"] == 1
        assert item["active_run"]["status"] == "running"
