"""`last_activity_at` is derived from trusted records and cannot be forged.

The value answers "when did governed work last happen here?", and the only honest
source for that is what Voscus itself committed. Every assertion below is
therefore about *provenance* as much as about arithmetic: a caller who wants a
Run to look busy must actually do governed work, and work that produced no
durable record must not register.

Three properties get the most attention, because they are the ones a naive
implementation gets wrong:

**Instants, not strings.** Contributing columns are not all one shape --
``actions.created_at`` and friends come from SQLite's ``DEFAULT
CURRENT_TIMESTAMP`` and carry no offset. Once two values share a date prefix,
``' '`` (0x20) sorts before ``'T'`` (0x54), so a ``SELECT MAX(...)`` ranks
``'2026-08-28 23:59:59'`` *below* ``'2026-08-28T05:01:00+00:00'`` and reports the
morning as more recent than the evening. There is a test for exactly that below.
(A differing year would still order correctly by text, which is why the test
pins both values to the same day -- otherwise it would prove nothing.)

**No credit for nothing.** Previews, refusals, rollbacks and exact replays leave
no row, so they cannot move the value.

**Operational is not governed.** Reconciliation attempts and lease heartbeats
are excluded on purpose: otherwise a background reconciler retrying an UNKNOWN
execution would keep a Run looking active forever with no new governance record.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from uuid import uuid4

import pytest

from tests.approvals_support import ADMIN_KEY
from tests.factories import make_action_dict
from tests.project_provisioning import provision_for_app
from voscus.app import create_app
from voscus.config import Config
from voscus.db.last_activity import run_last_activity_at, session_last_activity_at

FUTURE = "2099-06-01T12:00:00+00:00"


class ActivityConfig(Config):
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1", "key-2": "agent-2"}
    VOSCUS_ADMIN_KEY = ADMIN_KEY
    VOSCUS_OPERATOR_KEYS = {ADMIN_KEY: "operator-alice"}


def _headers(operation_key: str, *, key="key-1", project="act"):
    return {
        "X-Voscus-API-Key": key,
        "X-Voscus-Project-Key": project,
        "Idempotency-Key": operation_key,
    }


def _app():
    app = create_app(ActivityConfig)
    provision_for_app(app, project_key="act", agent_ids=("agent-1", "agent-2"))
    return app


def _tree(client, *, tag="t"):
    session = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers(f"s-{tag}"),
    ).get_json()
    run = client.post(
        f"/sessions/{session['session_id']}/runs", json={"objective": "work"},
        headers=_headers(f"r-{tag}"),
    ).get_json()
    return session, run


def _decide(client, session, run, *, tag, escalating=False):
    overrides = ({"action_type": "permission_grant", "target_system": "cloud"}
                 if escalating else {})
    return client.post(
        "/decisions",
        json={"action": make_action_dict(id=uuid4(), agent_id="agent-1", **overrides),
              "session_id": session["session_id"], "run_id": run["run_id"]},
        headers=_headers(f"d-{tag}"),
    ).get_json()


# --- each trusted source contributes ----------------------------------------

def test_a_new_run_reports_its_own_start():
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    _session, run = _tree(client, tag="start")
    # insert_run stamps started_at, created_at and updated_at microseconds apart,
    # so the expected value is the latest of the Run's own columns rather than
    # started_at specifically -- asserting the maximum, not a guess about which
    # of three near-simultaneous writes happens to win.
    own = conn.execute(
        "SELECT started_at, updated_at FROM runs WHERE run_id = ?", (run["run_id"],)
    ).fetchone()
    expected = max(datetime.fromisoformat(v) for v in tuple(own) if v)
    assert run_last_activity_at(conn, run["run_id"]) == expected


def test_completing_a_run_advances_its_activity():
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    _session, run = _tree(client, tag="done")
    before = run_last_activity_at(conn, run["run_id"])
    assert client.patch(
        f"/runs/{run['run_id']}", json={"status": "succeeded"}, headers=_headers("end"),
    ).status_code == 200
    after = run_last_activity_at(conn, run["run_id"])
    assert after > before, "a terminal transition is activity"


def test_a_linked_action_and_decision_contribute():
    """These columns are second-granular (SQLite's DEFAULT CURRENT_TIMESTAMP),
    so the fixture crosses a second boundary to make the Action strictly the
    most recent record rather than a tie with the Run's microsecond start."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session, run = _tree(client, tag="act")
    before = run_last_activity_at(conn, run["run_id"])
    time.sleep(1.05)
    _decide(client, session, run, tag="act")

    action_created = conn.execute(
        "SELECT created_at FROM actions WHERE run_id = ?", (run["run_id"],)
    ).fetchone()[0]
    after = run_last_activity_at(conn, run["run_id"])
    assert after > before
    assert after == datetime.fromisoformat(action_created).replace(tzinfo=UTC)


def test_resolving_an_approval_contributes_its_resolution_time():
    """`resolved_at`, not merely `created_at`: an approval that sat pending for
    an hour and was then decided is active *now*, not an hour ago."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session, run = _tree(client, tag="appr")
    escalated = _decide(client, session, run, tag="appr", escalating=True)
    assert escalated["decision"] == "ESCALATE"
    before = run_last_activity_at(conn, run["run_id"])

    with conn:
        conn.execute(
            "UPDATE escalations SET resolved_at = ?, status = 'approved' "
            "WHERE escalation_id = (SELECT escalation_id FROM escalations LIMIT 1)",
            (FUTURE,),
        )
    assert run_last_activity_at(conn, run["run_id"]) == datetime.fromisoformat(FUTURE)
    assert run_last_activity_at(conn, run["run_id"]) > before


@pytest.mark.parametrize(
    "column",
    ["authorized_at", "started_at", "completed_at", "cancelled_at", "timed_out_at",
     "unknown_at"],
)
def test_every_recognized_execution_transition_contributes(column, tmp_path):
    """An Execution's lifecycle is where most of a Run's real elapsed work lives,
    so each of its transition stamps counts -- not just when the row appeared."""
    from tests import agent_runtime_support as runtime_support
    from voscus.agent_runtime.models import RuntimeContext
    from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation

    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session, run = _tree(client, tag=f"exec-{column}")
    (tmp_path / "a.txt").write_text("hello")
    project_id = conn.execute(
        "SELECT project_id FROM runs WHERE run_id = ?", (run["run_id"],)
    ).fetchone()["project_id"]
    runtime, _db, _ex = runtime_support.make_runtime(conn)
    runtime.execute(
        runtime_support.fs_connector(tmp_path),
        FilesystemActionRequest(operation=FilesystemOperation.READ, path="a.txt"),
        RuntimeContext(actor=runtime_support.ACTOR, project_id=project_id,
                       session_id=session["session_id"], run_id=run["run_id"]),
        operation_key=f"act-exec-{column}",
    )
    before = run_last_activity_at(conn, run["run_id"])
    with conn:
        conn.execute(
            f"UPDATE executions SET {column} = ? WHERE run_id = ?",  # nosec B608
            (FUTURE, run["run_id"]),
        )
    assert run_last_activity_at(conn, run["run_id"]) == datetime.fromisoformat(FUTURE)
    assert run_last_activity_at(conn, run["run_id"]) > before


def test_a_session_reflects_the_activity_of_its_runs():
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session, run = _tree(client, tag="sess")
    _decide(client, session, run, tag="sess", escalating=True)
    with conn:
        conn.execute(
            "UPDATE escalations SET resolved_at = ? WHERE escalation_id = "
            "(SELECT escalation_id FROM escalations LIMIT 1)", (FUTURE,),
        )
    assert session_last_activity_at(
        conn, session["session_id"]
    ) == datetime.fromisoformat(FUTURE)


# --- what must NOT count -----------------------------------------------------

def test_a_reconciliation_attempt_is_operational_and_does_not_count(tmp_path):
    """UNKNOWN -> UNKNOWN moves `last_reconciliation_attempt_at` and appends an
    event the service itself documents as "not a matrix transition". Counting it
    would let a retry loop keep a stalled Run looking active indefinitely."""
    from tests import agent_runtime_support as runtime_support
    from voscus.agent_runtime.models import RuntimeContext
    from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation

    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session, run = _tree(client, tag="recon")
    (tmp_path / "a.txt").write_text("hello")
    project_id = conn.execute(
        "SELECT project_id FROM runs WHERE run_id = ?", (run["run_id"],)
    ).fetchone()["project_id"]
    runtime, _db, _ex = runtime_support.make_runtime(conn)
    runtime.execute(
        runtime_support.fs_connector(tmp_path),
        FilesystemActionRequest(operation=FilesystemOperation.READ, path="a.txt"),
        RuntimeContext(actor=runtime_support.ACTOR, project_id=project_id,
                       session_id=session["session_id"], run_id=run["run_id"]),
        operation_key="act-recon",
    )
    before = run_last_activity_at(conn, run["run_id"])
    with conn:
        conn.execute(
            "UPDATE executions SET last_reconciliation_attempt_at = ? WHERE run_id = ?",
            (FUTURE, run["run_id"]),
        )
    assert run_last_activity_at(conn, run["run_id"]) == before, (
        "a reconciliation attempt is operational, not governed activity"
    )


def test_caller_metadata_cannot_forge_activity():
    """The forgery attempt, made explicitly. Nothing a caller writes -- ordinary
    metadata, the reserved provenance keys, or an invented timestamp field --
    reaches the derivation, which reads server-written columns only."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers("s-forge"),
    ).get_json()
    run = client.post(
        f"/sessions/{session['session_id']}/runs",
        json={
            "objective": "work",
            "metadata": {
                "last_activity_at": FUTURE,
                "started_at": FUTURE,
                "updated_at": FUTURE,
                "voscus.environment": "production",
            },
        },
        headers=_headers("r-forge"),
    ).get_json()
    derived = run_last_activity_at(conn, run["run_id"])
    assert derived < datetime.fromisoformat(FUTURE), (
        "the 2099 values the caller supplied must not reach the derivation"
    )
    assert derived >= datetime.fromisoformat(run["started_at"])
    assert derived < datetime.now(UTC).replace(year=datetime.now(UTC).year + 1)


def test_an_agent_supplied_action_timestamp_is_not_activity():
    """`actions` carries both a caller-supplied `timestamp` and a server-written
    `created_at`. Only the second is evidence; reading the first would hand an
    agent the pen."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session, run = _tree(client, tag="stamp")
    client.post(
        "/decisions",
        json={"action": make_action_dict(id=uuid4(), agent_id="agent-1",
                                         timestamp=FUTURE),
              "session_id": session["session_id"], "run_id": run["run_id"]},
        headers=_headers("d-stamp"),
    )
    stored = conn.execute(
        "SELECT timestamp FROM actions WHERE run_id = ?", (run["run_id"],)
    ).fetchone()[0]
    assert FUTURE[:4] in str(stored), "precondition: the agent's 2099 stamp was stored"
    assert run_last_activity_at(conn, run["run_id"]) < datetime.fromisoformat(FUTURE)


def test_a_refused_request_and_an_exact_replay_leave_activity_untouched():
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session, run = _tree(client, tag="noop")
    _decide(client, session, run, tag="noop")
    settled = run_last_activity_at(conn, run["run_id"])

    # The SAME action under the SAME key -- a genuine replay. A fresh action id
    # would be different intent and would (correctly) conflict instead.
    action = make_action_dict(id=uuid4(), agent_id="agent-1")
    first = client.post(
        "/decisions",
        json={"action": action, "session_id": session["session_id"],
              "run_id": run["run_id"]},
        headers=_headers("d-replay"),
    )
    assert first.status_code == 200, first.get_json()
    settled = run_last_activity_at(conn, run["run_id"])
    replay = client.post(
        "/decisions",
        json={"action": action, "session_id": session["session_id"],
              "run_id": run["run_id"]},
        headers=_headers("d-replay"),
    )
    assert replay.status_code == 200, replay.get_json()
    assert run_last_activity_at(conn, run["run_id"]) == settled, "a replay is not activity"

    refused = client.post(
        f"/sessions/{session['session_id']}/runs",
        json={"objective": "different"}, headers=_headers("r-noop"),
    )
    assert refused.status_code == 409
    assert run_last_activity_at(conn, run["run_id"]) == settled, "a refusal is not activity"


def test_reading_a_terminal_run_does_not_change_its_activity():
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    _session, run = _tree(client, tag="read")
    client.patch(
        f"/runs/{run['run_id']}", json={"status": "succeeded"}, headers=_headers("end-read"),
    )
    settled = run_last_activity_at(conn, run["run_id"])
    for index in range(3):
        body = client.get(
            f"/runs/{run['run_id']}", headers=_headers(f"g-{index}"),
        ).get_json()
        assert body["last_activity_at"] == settled.isoformat()
    assert run_last_activity_at(conn, run["run_id"]) == settled


def test_archiving_the_project_does_not_change_activity():
    """Archival is a Project-level state change; it creates no Session or Run
    record, so it is not activity. Documented, and asserted here."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session, run = _tree(client, tag="arch")
    settled_run = run_last_activity_at(conn, run["run_id"])
    settled_session = session_last_activity_at(conn, session["session_id"])
    project_id = conn.execute(
        "SELECT project_id FROM project_keys WHERE project_key = 'act'"
    ).fetchone()[0]

    archived = client.post(
        f"/projects/{project_id}/archive", headers={"X-Voscus-Admin-Key": ADMIN_KEY},
    )
    assert archived.status_code == 200, archived.get_json()
    assert run_last_activity_at(conn, run["run_id"]) == settled_run
    assert session_last_activity_at(conn, session["session_id"]) == settled_session


# --- correctness properties --------------------------------------------------

def test_a_legacy_space_form_timestamp_is_compared_as_an_instant():
    """The bug a `SELECT MAX(...)` would ship.

    ' ' (0x20) sorts before 'T' (0x54), so lexically a space-form 2099 value
    ranks *below* an ISO 2026 one and the derivation would report the older
    instant as the most recent activity.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session, run = _tree(client, tag="legacy")
    _decide(client, session, run, tag="legacy", escalating=True)
    # Same calendar day as the ISO value on purpose: the space-vs-'T' inversion
    # only bites once the date prefix matches. A different year would be ordered
    # correctly even lexically, and would prove nothing.
    today = datetime.now(UTC).strftime("%Y-%m-%d")
    legacy_future = f"{today} 23:59:59"  # space-separated, no offset, late today
    with conn:
        conn.execute(
            "UPDATE escalations SET resolved_at = ? WHERE escalation_id = "
            "(SELECT escalation_id FROM escalations LIMIT 1)", (legacy_future,),
        )

    iso_now = conn.execute(
        "SELECT started_at FROM runs WHERE run_id = ?", (run["run_id"],)
    ).fetchone()[0]
    assert legacy_future < iso_now, (
        "precondition: lexically the 2099 legacy value sorts BELOW the ISO value"
    )
    assert run_last_activity_at(conn, run["run_id"]) == datetime.fromisoformat(
        f"{today}T23:59:59+00:00"
    ), "compared as instants, 23:59 must win over the morning's ISO value"


def test_activity_never_moves_backwards_as_records_accumulate():
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session, run = _tree(client, tag="mono")
    seen = [run_last_activity_at(conn, run["run_id"])]
    for index in range(3):
        _decide(client, session, run, tag=f"mono-{index}")
        seen.append(run_last_activity_at(conn, run["run_id"]))
    client.patch(
        f"/runs/{run['run_id']}", json={"status": "succeeded"}, headers=_headers("end-mono"),
    )
    seen.append(run_last_activity_at(conn, run["run_id"]))
    assert seen == sorted(seen), f"activity moved backwards: {seen}"


def test_activity_is_scoped_to_its_own_run_and_session():
    """A sibling Run's work is not this Run's activity, and one agent's records
    never leak into another's view."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session, run_a = _tree(client, tag="scope-a")
    run_b = client.post(
        f"/sessions/{session['session_id']}/runs", json={"objective": "sibling"},
        headers=_headers("r-scope-b"),
    ).get_json()
    _decide(client, session, run_b, tag="scope-b", escalating=True)
    with conn:
        conn.execute(
            "UPDATE escalations SET resolved_at = ? WHERE escalation_id = "
            "(SELECT escalation_id FROM escalations LIMIT 1)", (FUTURE,),
        )

    assert run_last_activity_at(conn, run_b["run_id"]) == datetime.fromisoformat(FUTURE)
    assert run_last_activity_at(conn, run_a["run_id"]) < datetime.fromisoformat(FUTURE), (
        "a sibling Run's approval is not this Run's activity"
    )
    # The Session, which owns both, does see it.
    assert session_last_activity_at(
        conn, session["session_id"]
    ) == datetime.fromisoformat(FUTURE)


def test_another_agents_run_is_not_readable_and_so_neither_is_its_activity():
    """The derivation runs inside the ownership-filtered read, so it can never
    widen disclosure: the whole response is refused, activity included."""
    app = _app()
    client = app.test_client()
    _session, run = _tree(client, tag="own")
    intruder = client.get(
        f"/runs/{run['run_id']}",
        headers=_headers("g-own", key="key-2"),
    )
    assert intruder.status_code == 404, intruder.get_json()
