"""Run completion replay -- the symmetric half of the Session rule.

``complete_run`` carried the same defect ``complete_session`` did: it returned
success whenever the stored status already equalled the requested one, ignoring
the operation key entirely. A brand-new request could therefore re-assert a
Run's settled outcome and be answered 200.

Fixing only the Session half would have left one API answering 409 and the other
200 for the same question, so both moved together. This file covers the Run
side; the exhaustive matrix lives in ``test_session_transition_matrix.py`` and is
not duplicated here -- only the cell whose behaviour changed, plus its replay
axis, which is the part a Run-specific regression would land in.
"""

from __future__ import annotations

import pytest

from tests.project_provisioning import provision_for_app
from voscus.app import create_app
from voscus.config import Config
from voscus.domain_model.enums import TERMINAL_RUN_STATUSES, RunStatus


class RunReplayConfig(Config):
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1"}


def _app():
    app = create_app(RunReplayConfig)
    provision_for_app(app, project_key="proj", agent_ids=("agent-1",))
    return app


def _headers(operation_key: str):
    return {
        "X-Voscus-API-Key": "key-1",
        "X-Voscus-Project-Key": "proj",
        "Idempotency-Key": operation_key,
    }


def _run(client, tag: str) -> str:
    session = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers(f"s-{tag}"),
    ).get_json()
    run = client.post(
        f"/sessions/{session['session_id']}/runs", json={"objective": "work"},
        headers=_headers(f"r-{tag}"),
    )
    assert run.status_code == 201, run.get_json()
    return run.get_json()["run_id"]


def _run_events(conn, run_id: str) -> list[str]:
    return [
        row["event_type"] for row in conn.execute(
            "SELECT event_type FROM audit_log WHERE metadata_json LIKE ? "
            "ORDER BY rowid ASC", (f'%"{run_id}"%',),
        ).fetchall()
    ]


def test_an_exact_replay_returns_the_run_and_emits_no_second_event():
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    run_id = _run(client, "replay")

    first = client.patch(
        f"/runs/{run_id}", json={"status": "succeeded", "summary": "done"},
        headers=_headers("run-complete"),
    )
    assert first.status_code == 200, first.get_json()
    events_before = _run_events(conn, run_id)

    for _ in range(3):
        replay = client.patch(
            f"/runs/{run_id}", json={"status": "succeeded", "summary": "done"},
            headers=_headers("run-complete"),
        )
        assert replay.status_code == 200, replay.get_json()
        assert replay.get_json()["completed_at"] == first.get_json()["completed_at"]
    assert _run_events(conn, run_id) == events_before


@pytest.mark.parametrize(
    "terminal", sorted(status.value for status in TERMINAL_RUN_STATUSES),
)
def test_the_same_terminal_status_under_a_new_key_is_refused(terminal):
    """The defect, for every terminal Run status.

    Parametrised across all four because the old branch compared statuses
    generically -- a fix that only covered ``succeeded`` would leave the others
    answering 200 to a brand-new request against settled history.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    run_id = _run(client, f"newkey-{terminal}")

    body = {"status": terminal, "summary": "done"}
    assert client.patch(
        f"/runs/{run_id}", json=body, headers=_headers(f"first-{terminal}"),
    ).status_code == 200
    events_before = _run_events(conn, run_id)

    refused = client.patch(
        f"/runs/{run_id}", json=body, headers=_headers(f"second-{terminal}"),
    )
    assert refused.status_code == 409, refused.get_json()
    assert refused.get_json()["error"]["code"] == "invalid_lifecycle_transition"
    assert _run_events(conn, run_id) == events_before
    assert conn.execute(
        "SELECT status FROM runs WHERE run_id = ?", (run_id,),
    ).fetchone()["status"] == terminal


def test_the_same_key_with_a_changed_payload_conflicts():
    app = _app()
    client = app.test_client()
    run_id = _run(client, "conflict")
    client.patch(
        f"/runs/{run_id}", json={"status": "succeeded", "summary": "first"},
        headers=_headers("shared"),
    )
    conflict = client.patch(
        f"/runs/{run_id}", json={"status": "succeeded", "summary": "second"},
        headers=_headers("shared"),
    )
    assert conflict.status_code == 409, conflict.get_json()
    assert conflict.get_json()["error"]["code"] == "idempotency_conflict"


def test_a_different_terminal_status_under_a_new_key_is_still_refused():
    """Unchanged behaviour, asserted so the fix did not narrow it.

    ``succeeded -> failed`` was already refused. The new key check must not have
    replaced that rule, only the same-status shortcut ahead of it.
    """
    app = _app()
    client = app.test_client()
    run_id = _run(client, "different")
    client.patch(
        f"/runs/{run_id}", json={"status": "succeeded"}, headers=_headers("done"),
    )
    refused = client.patch(
        f"/runs/{run_id}", json={"status": "failed", "summary": "no"},
        headers=_headers("reversal"),
    )
    assert refused.status_code == 409
    assert refused.get_json()["error"]["code"] == "invalid_lifecycle_transition"


def test_a_non_terminal_target_is_refused_before_anything_else():
    """``running -> running`` never reaches the replay question."""
    app = _app()
    client = app.test_client()
    run_id = _run(client, "nonterminal")
    for target in ("running", "pending"):
        refused = client.patch(
            f"/runs/{run_id}", json={"status": target},
            headers=_headers(f"nonterminal-{target}"),
        )
        assert refused.status_code == 409, (target, refused.get_json())
        assert refused.get_json()["error"]["code"] == "invalid_lifecycle_transition"


def test_a_run_under_a_terminal_session_can_still_be_closed():
    """Abnormal Session termination does not strand its children.

    Completing a Session is gated on its Runs, but the reverse is deliberately
    not true: a Run under a failed or cancelled Session must remain closable, or
    the permitted abnormal-termination path would leave history that can never
    be finished.
    """
    app = _app()
    client = app.test_client()
    session = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers("orphan-session"),
    ).get_json()
    run = client.post(
        f"/sessions/{session['session_id']}/runs", json={"objective": "work"},
        headers=_headers("orphan-run"),
    ).get_json()
    assert client.patch(
        f"/sessions/{session['session_id']}",
        json={"status": "cancelled", "summary": "operator stopped it"},
        headers=_headers("orphan-cancel"),
    ).status_code == 200

    closed = client.patch(
        f"/runs/{run['run_id']}", json={"status": "cancelled", "summary": "stopped"},
        headers=_headers("orphan-close"),
    )
    assert closed.status_code == 200, closed.get_json()
    assert closed.get_json()["status"] == RunStatus.CANCELLED.value
