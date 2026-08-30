"""The Run transition matrix, and the three axes that are easy to conflate.

`ALLOWED_RUN_TRANSITIONS` is now the *sole* authority on Run state changes:
``complete_run`` carries no membership guards of its own, so a change to the
table is a change to enforced behaviour. That is what makes the sweep below
meaningful rather than decorative.

Three separate questions, kept apart on purpose:

**Transition** — is this edge in the graph? Refused with ``409
invalid_lifecycle_transition``. Every matrix case supplies *valid evidence* for
its target so it is testing the edge and nothing else.

**Evidence** — does this terminal outcome carry the reason it needs? Refused with
``400 invalid_request``, because a missing required field is a malformed request,
not a lifecycle conflict.

**Replay** — is this the same request arriving twice? Identified by the operation
key and fingerprint, answered *before* either validation. So ``succeeded →
succeeded`` is simultaneously forbidden as a transition and legal as a replay,
and which one a caller gets depends entirely on the key presented.
"""

from __future__ import annotations

import ast
import itertools
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from tests.project_provisioning import provision_for_app, provision_project
from voscus.app import create_app
from voscus.config import Config
from voscus.db import domain_store
from voscus.db.audit_hash import verify_audit_chain
from voscus.db.lifecycle_service import SessionRunLifecycleService, _fingerprint
from voscus.db.store import connect_db, initialize_db
from voscus.domain_model.enums import TERMINAL_RUN_STATUSES, RunStatus
from voscus.domain_model.lifecycle_transitions import ALLOWED_RUN_TRANSITIONS
from voscus.domain_model.run import Run

ALL_STATUSES = tuple(RunStatus)

# Terminal outcomes whose meaning is lost without a stated reason. Written out
# here rather than imported, so a change to the production set has to be
# mirrored deliberately instead of silently agreeing with itself.
NEEDS_REASON = {RunStatus.FAILED, RunStatus.CANCELLED}


class MatrixConfig(Config):
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1"}


def _app():
    app = create_app(MatrixConfig)
    provision_for_app(app, project_key="proj", agent_ids=("agent-1",))
    return app


def _headers(operation_key: str):
    return {
        "X-Voscus-API-Key": "key-1",
        "X-Voscus-Project-Key": "proj",
        "Idempotency-Key": operation_key,
    }


def _body(target: RunStatus) -> dict:
    body: dict[str, object] = {"status": target.value}
    if target in NEEDS_REASON:
        body["summary"] = f"reason for {target.value}"
    return body


def _events(conn, run_id: str) -> list[str]:
    return [
        row["event_type"] for row in conn.execute(
            "SELECT event_type FROM audit_log WHERE metadata_json LIKE ? "
            "ORDER BY rowid ASC", (f'%"{run_id}"%',),
        ).fetchall()
    ]


def _run_in_state(app, client, state: RunStatus, tag: str) -> str:
    """A Run committed in ``state``.

    PENDING is built through the persistence primitive: no managed writer emits
    it, so a fixture is the only way it can exist -- which is precisely the
    compatibility case the value is retained for.
    """
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers(f"s-{tag}"),
    ).get_json()

    if state is RunStatus.PENDING:
        project_id = conn.execute(
            "SELECT project_id FROM project_keys WHERE project_key = 'proj'"
        ).fetchone()["project_id"]
        reserved = Run(
            project_id=project_id, session_id=session["session_id"],
            run_type="agent_task", status=RunStatus.PENDING, initiated_by="agent-1",
        )
        with conn:
            domain_store.insert_run(conn, reserved)
            conn.execute(
                """UPDATE runs SET owner_agent_id = ?, project_scope = ?, objective = ?,
                          create_idempotency_key = ?, create_fingerprint = ?
                   WHERE run_id = ?""",
                ("agent-1", "proj", "legacy", f"pending-{tag}", "fp", reserved.run_id),
            )
        return reserved.run_id

    created = client.post(
        f"/sessions/{session['session_id']}/runs", json={"objective": "work"},
        headers=_headers(f"r-{tag}"),
    )
    assert created.status_code == 201, created.get_json()
    run_id = created.get_json()["run_id"]
    if state is RunStatus.RUNNING:
        return run_id

    ended = client.patch(
        f"/runs/{run_id}", json=_body(state), headers=_headers(f"end-{tag}"),
    )
    assert ended.status_code == 200, ended.get_json()
    assert ended.get_json()["status"] == state.value
    return run_id


# --- the matrix -------------------------------------------------------------


@pytest.mark.parametrize(
    "source,target",
    list(itertools.product(ALL_STATUSES, ALL_STATUSES)),
    ids=lambda value: value.value if isinstance(value, RunStatus) else str(value),
)
def test_every_ordered_run_status_pair_is_classified(source, target):
    """All 36 pairs, each attempted under a FRESH operation key.

    The fresh key is what makes every case a genuinely new request, so
    ``succeeded → succeeded`` is measured as the transition it claims to be
    rather than being answered by the replay path.
    """
    app = _app()
    client = app.test_client()
    run_id = _run_in_state(app, client, source, f"{source.value}-{target.value}")

    response = client.patch(
        f"/runs/{run_id}", json=_body(target),
        headers=_headers(f"attempt-{source.value}-{target.value}"),
    )

    allowed = target in ALLOWED_RUN_TRANSITIONS[source]
    if allowed:
        assert response.status_code == 200, response.get_json()
        assert response.get_json()["status"] == target.value
    else:
        assert response.status_code == 409, response.get_json()
        assert response.get_json()["error"]["code"] == "invalid_lifecycle_transition"
        assert app.config["VOSCUS_DB_SERVICE"].connection.execute(
            "SELECT status FROM runs WHERE run_id = ?", (run_id,),
        ).fetchone()["status"] == source.value


def test_the_matrix_is_exactly_running_to_terminal():
    """The graph's shape, asserted independently of the 36 cases.

    The sweep proves each cell; this proves the table. It is also the killer for
    a mutation the sweep cannot catch: adding ``succeeded → running`` passes the
    matrix and is then refused by the guarded UPDATE's ``status = 'running'``
    predicate, producing the same 409 — so only an assertion on the table itself
    notices.
    """
    assert set(ALLOWED_RUN_TRANSITIONS) == set(RunStatus)
    assert ALLOWED_RUN_TRANSITIONS[RunStatus.RUNNING] == TERMINAL_RUN_STATUSES
    assert ALLOWED_RUN_TRANSITIONS[RunStatus.PENDING] == frozenset(), (
        "PENDING is a compatibility value with no managed writer behind it"
    )
    for terminal in TERMINAL_RUN_STATUSES:
        assert ALLOWED_RUN_TRANSITIONS[terminal] == frozenset(), terminal


def test_the_run_status_vocabulary_is_exactly_these_six_values():
    assert {status.value for status in RunStatus} == {
        "pending", "running", "succeeded", "failed", "cancelled", "timed_out",
    }


def test_a_pending_run_stays_readable_and_is_not_completable():
    """Both halves of the PENDING contract in one place.

    Readable, because migrated records must not become unreachable. Not
    completable, because it has no modeled outgoing transition -- an announced
    change from the previous behaviour, where the guarded UPDATE matched
    ``status IN ('pending','running')``.
    """
    app = _app()
    client = app.test_client()
    run_id = _run_in_state(app, client, RunStatus.PENDING, "readable")

    fetched = client.get(
        f"/runs/{run_id}",
        headers={"X-Voscus-API-Key": "key-1", "X-Voscus-Project-Key": "proj"},
    )
    assert fetched.status_code == 200
    assert fetched.get_json()["status"] == "pending"
    assert fetched.get_json()["started_at"] is None
    assert fetched.get_json()["duration_seconds"] is None

    refused = client.patch(
        f"/runs/{run_id}", json={"status": "cancelled", "summary": "too late"},
        headers=_headers("pending-complete"),
    )
    assert refused.status_code == 409, refused.get_json()
    assert refused.get_json()["error"]["code"] == "invalid_lifecycle_transition"


# --- terminal evidence ------------------------------------------------------


@pytest.mark.parametrize("target", sorted(NEEDS_REASON, key=lambda s: s.value))
def test_failed_and_cancelled_runs_require_a_stated_reason(target):
    """A 400, deliberately — a missing field is not a lifecycle conflict.

    Getting the code wrong is silent in both directions: a 409 would tell the
    caller the Run is closed when it is open, and letting it through leaves a
    terminal record whose meaning nobody can reconstruct.
    """
    app = _app()
    client = app.test_client()
    for index, summary in enumerate((None, "", "   ", "\t\n ")):
        run_id = _run_in_state(
            app, client, RunStatus.RUNNING, f"evidence-{target.value}-{index}",
        )
        body: dict[str, object] = {"status": target.value}
        if summary is not None:
            body["summary"] = summary
        response = client.patch(
            f"/runs/{run_id}", json=body,
            headers=_headers(f"evidence-{target.value}-{index}"),
        )
        assert response.status_code == 400, (summary, response.get_json())
        assert response.get_json()["error"]["code"] == "invalid_request"
        assert app.config["VOSCUS_DB_SERVICE"].connection.execute(
            "SELECT status FROM runs WHERE run_id = ?", (run_id,),
        ).fetchone()["status"] == "running", "a refused request must not transition"


@pytest.mark.parametrize("target", ["succeeded", "timed_out"])
def test_succeeded_and_timed_out_need_no_reason(target):
    """Not every ending has a story. A Run that simply finished is legitimate
    history, and TIMED_OUT is produced by a timeout with nothing to say -- the
    machine-generated analogue of a Session's EXPIRED."""
    app = _app()
    client = app.test_client()
    run_id = _run_in_state(app, client, RunStatus.RUNNING, f"bare-{target}")
    response = client.patch(
        f"/runs/{run_id}", json={"status": target}, headers=_headers(f"bare-{target}"),
    )
    assert response.status_code == 200, response.get_json()
    assert response.get_json()["status"] == target


def test_a_required_run_summary_is_stored_and_fingerprinted_unstripped():
    """Only the emptiness check strips.

    Normalizing before hashing would give two genuinely different requests one
    fingerprint, so a retry carrying different text would replay as the first
    instead of conflicting.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    run_id = _run_in_state(app, client, RunStatus.RUNNING, "unstripped")
    padded = "  the reason  "
    assert client.patch(
        f"/runs/{run_id}", json={"status": "failed", "summary": padded},
        headers=_headers("unstripped"),
    ).status_code == 200

    row = conn.execute(
        "SELECT summary, failure_summary, failure_code, completion_fingerprint "
        "FROM runs WHERE run_id = ?", (run_id,),
    ).fetchone()
    assert row["summary"] == padded
    assert row["failure_summary"] == padded
    assert row["failure_code"] == "reported_failed"
    assert row["completion_fingerprint"] == _fingerprint(
        "complete_run", {"run_id": run_id, "status": "failed", "summary": padded},
    )


@pytest.mark.parametrize("terminal", ["succeeded", "cancelled", "timed_out"])
def test_only_a_failed_run_carries_failure_evidence(terminal):
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    run_id = _run_in_state(app, client, RunStatus.RUNNING, f"clean-{terminal}")
    client.patch(
        f"/runs/{run_id}", json=_body(RunStatus(terminal)),
        headers=_headers(f"clean-{terminal}"),
    )
    row = conn.execute(
        "SELECT failure_code, failure_summary FROM runs WHERE run_id = ?", (run_id,),
    ).fetchone()
    assert row["failure_code"] is None and row["failure_summary"] is None


# --- replay, a separate axis ------------------------------------------------


def test_an_exact_run_replay_returns_the_record_and_emits_no_second_event():
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    run_id = _run_in_state(app, client, RunStatus.RUNNING, "replay")

    first = client.patch(
        f"/runs/{run_id}", json={"status": "failed", "summary": "boom"},
        headers=_headers("replay-key"),
    )
    assert first.status_code == 200
    events_before = _events(conn, run_id)

    for _ in range(3):
        replay = client.patch(
            f"/runs/{run_id}", json={"status": "failed", "summary": "boom"},
            headers=_headers("replay-key"),
        )
        assert replay.status_code == 200, replay.get_json()
        assert replay.get_json()["completed_at"] == first.get_json()["completed_at"]
    assert _events(conn, run_id) == events_before


def test_the_same_terminal_run_status_under_a_new_key_is_refused():
    """Replay is identified by the KEY, never by the resulting status."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    run_id = _run_in_state(app, client, RunStatus.RUNNING, "newkey")
    client.patch(
        f"/runs/{run_id}", json={"status": "succeeded"}, headers=_headers("first-key"),
    )
    events_before = _events(conn, run_id)

    refused = client.patch(
        f"/runs/{run_id}", json={"status": "succeeded"},
        headers=_headers("a-different-key"),
    )
    assert refused.status_code == 409, refused.get_json()
    assert refused.get_json()["error"]["code"] == "invalid_lifecycle_transition"
    assert _events(conn, run_id) == events_before


def test_the_same_key_with_a_changed_run_payload_conflicts():
    app = _app()
    client = app.test_client()
    run_id = _run_in_state(app, client, RunStatus.RUNNING, "conflict")
    client.patch(
        f"/runs/{run_id}", json={"status": "failed", "summary": "first"},
        headers=_headers("shared"),
    )
    conflict = client.patch(
        f"/runs/{run_id}", json={"status": "failed", "summary": "second"},
        headers=_headers("shared"),
    )
    assert conflict.status_code == 409, conflict.get_json()
    assert conflict.get_json()["error"]["code"] == "idempotency_conflict"


def test_a_run_completed_before_the_evidence_rule_still_replays():
    """Why replay is decided BEFORE evidence validation.

    A record written when ``failed`` needed no summary must still be retrievable
    by the key that wrote it. Re-validating a replay against a rule the record
    predates would mean a client that lost a response could never recover it.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    run_id = _run_in_state(app, client, RunStatus.RUNNING, "historical")

    legacy_fingerprint = _fingerprint(
        "complete_run", {"run_id": run_id, "status": "failed", "summary": None},
    )
    # completed_at must sit at or after started_at AND created_at, so take a
    # fresh reading rather than reusing started_at -- created_at is stamped
    # microseconds later during construction, and an earlier updated_at would
    # fail the model's timestamp-order rule on the way back in.
    finished = datetime.now(UTC).isoformat()
    with conn:
        conn.execute(
            """UPDATE runs SET status = 'failed', completed_at = ?, updated_at = ?,
                   failure_code = 'reported_failed', failure_summary = NULL,
                   summary = NULL, completion_idempotency_key = ?,
                   completion_fingerprint = ?
               WHERE run_id = ?""",
            (finished, finished, "legacy-key", legacy_fingerprint, run_id),
        )
    events_before = _events(conn, run_id)

    replay = client.patch(
        f"/runs/{run_id}", json={"status": "failed"}, headers=_headers("legacy-key"),
    )
    assert replay.status_code == 200, replay.get_json()
    assert replay.get_json()["status"] == "failed"
    assert replay.get_json()["summary"] is None
    assert _events(conn, run_id) == events_before


# --- duration ---------------------------------------------------------------


def test_duration_is_null_while_running_and_derived_once_complete():
    app = _app()
    client = app.test_client()
    run_id = _run_in_state(app, client, RunStatus.RUNNING, "duration")

    running = client.get(
        f"/runs/{run_id}",
        headers={"X-Voscus-API-Key": "key-1", "X-Voscus-Project-Key": "proj"},
    ).get_json()
    assert running["duration_seconds"] is None, "a running Run has no end yet"

    done = client.patch(
        f"/runs/{run_id}", json={"status": "succeeded"}, headers=_headers("dur-end"),
    ).get_json()
    assert done["duration_seconds"] is not None
    assert done["duration_seconds"] >= 0
    started = datetime.fromisoformat(done["started_at"])
    completed = datetime.fromisoformat(done["completed_at"])
    assert done["duration_seconds"] == pytest.approx(
        (completed - started).total_seconds()
    )


def test_a_run_longer_than_a_day_reports_its_whole_duration(tmp_path):
    """The `timedelta.seconds` trap, made to fail.

    ``timedelta.seconds`` is the seconds component *within* a day, so a 25-hour
    Run would report 3600 and look like an hour. Only a span crossing midnight
    distinguishes it from ``total_seconds()``.
    """
    conn = connect_db(str(tmp_path / "long.db"))
    try:
        initialize_db(conn)
        provision_project(conn, project_key="long", agent_ids=("agent-1",))
        service = SessionRunLifecycleService(conn)
        session, _ = service.start_session(
            agent_id="agent-1", project_scope="long", agent_name="codex",
            metadata={}, operation_key="long-session",
        )
        run, _ = service.start_run(
            session.session_id, agent_id="agent-1", project_scope="long",
            objective="work", metadata={}, operation_key="long-run",
        )
        conn.commit()

        # The span is built by moving the END forward, never the start back:
        # migration 041 makes started_at immutable, and a test that rewrote it
        # would be asserting against a row production can no longer produce.
        started = domain_store.load_run(conn, run.run_id).started_at
        finished = started + timedelta(hours=25, seconds=30)
        with conn:
            conn.execute(
                "UPDATE runs SET completed_at = ?, status = 'succeeded' WHERE run_id = ?",
                (finished.isoformat(), run.run_id),
            )

        from voscus.routes.lifecycle import _run_duration_seconds
        stored = domain_store.load_run(conn, run.run_id)
        assert _run_duration_seconds(stored) == 90030.0, (
            "must be total_seconds(); timedelta.seconds would report 5430"
        )
    finally:
        conn.close()


# --- atomicity --------------------------------------------------------------


def test_a_failed_audit_append_rolls_the_run_transition_back(tmp_path, monkeypatch):
    """A Run state without canonical ordering evidence is not acceptable.

    Read back through a FRESH connection: the mutating connection could
    otherwise report a value that never committed.
    """
    db_path = str(tmp_path / "run-atomic.db")
    conn = connect_db(db_path)
    try:
        initialize_db(conn)
        provision_project(conn, project_key="atomic", agent_ids=("agent-1",))
        service = SessionRunLifecycleService(conn)
        session, _ = service.start_session(
            agent_id="agent-1", project_scope="atomic", agent_name="codex",
            metadata={}, operation_key="atomic-session",
        )
        run, _ = service.start_run(
            session.session_id, agent_id="agent-1", project_scope="atomic",
            objective="work", metadata={}, operation_key="atomic-run",
        )
        conn.commit()

        def boom(*_args, **_kwargs):
            raise RuntimeError("injected audit failure")

        monkeypatch.setattr("voscus.db.lifecycle_service.append_audit_event", boom)
        with pytest.raises(RuntimeError, match="injected audit failure"):
            service.complete_run(
                run.run_id, agent_id="agent-1", project_scope="atomic",
                status=RunStatus.SUCCEEDED, summary="done",
                operation_key="atomic-complete",
            )
    finally:
        conn.close()

    fresh = connect_db(db_path)
    try:
        row = fresh.execute(
            "SELECT status, completed_at, completion_idempotency_key FROM runs "
            "WHERE run_id = ?", (run.run_id,),
        ).fetchone()
        assert row["status"] == "running", "the transition must roll back with its evidence"
        assert row["completed_at"] is None
        assert row["completion_idempotency_key"] is None
        assert fresh.execute(
            "SELECT COUNT(*) FROM audit_log WHERE event_type = 'run_completed'"
        ).fetchone()[0] == 0
        assert verify_audit_chain(fresh).valid is True
    finally:
        fresh.close()


# --- source contracts: claims with no observable difference -----------------
#
# Two of this chunk's guarantees cannot be asserted behaviourally, and saying so
# is more honest than inventing a behavioural test that passes for the wrong
# reason:
#
#   * "the guarded UPDATE narrowed to running" -- restoring the old
#     ``status IN ('pending','running')`` changes nothing observable, because the
#     matrix now rejects PENDING before the UPDATE is ever reached;
#   * "the matrix is the sole enforcement path" -- reinstating the old membership
#     guards produces the identical 409 the matrix produces.
#
# The repository already uses source-contract assertions for exactly this shape
# of claim (test_the_known_lifecycle_writer_set_has_not_changed,
# test_resolution_has_exactly_one_canonical_path).



# --- explicit failure evidence over HTTP -------------------------------------
#
# `failure_code` and `failure_summary` are written to the row by `complete_run`
# and carried on the domain object, but were absent from every Run response --
# so the only failure evidence an operator could read over HTTP was `summary`,
# and the FAILED/CANCELLED asymmetry the domain model enforces was invisible.


def test_a_failed_run_reports_both_pieces_of_failure_evidence():
    app = _app()
    client = app.test_client()
    run_id = _run_in_state(app, client, RunStatus.RUNNING, "fail-evidence")

    ended = client.patch(
        f"/runs/{run_id}", json={"status": "failed", "summary": "connector exploded"},
        headers=_headers("end-fail-evidence"),
    )
    assert ended.status_code == 200, ended.get_json()
    body = ended.get_json()

    # The source of the report, not a causal category -- it is the same constant
    # for every failure and carries no taxonomy.
    assert body["failure_code"] == "reported_failed"
    assert body["failure_summary"] == "connector exploded"
    assert body["summary"] == "connector exploded"


@pytest.mark.parametrize(
    "target,reason",
    [
        (RunStatus.CANCELLED, "operator stopped it"),
        (RunStatus.SUCCEEDED, None),
        (RunStatus.TIMED_OUT, None),
    ],
)
def test_no_other_terminal_status_carries_failure_evidence(target, reason):
    """CANCELLED is the interesting one: it requires a reason, and that reason
    lives in `summary`. `failure_summary` stays null, so the two fields are not
    interchangeable and a reader cannot treat `failure_summary` as "the reason"."""
    app = _app()
    client = app.test_client()
    run_id = _run_in_state(app, client, RunStatus.RUNNING, f"nofail-{target.value}")

    payload = {"status": target.value}
    if reason is not None:
        payload["summary"] = reason
    ended = client.patch(
        f"/runs/{run_id}", json=payload, headers=_headers(f"end-nofail-{target.value}"),
    )
    assert ended.status_code == 200, ended.get_json()
    body = ended.get_json()
    assert body["failure_code"] is None
    assert body["failure_summary"] is None
    if reason is not None:
        assert body["summary"] == reason


def test_a_running_run_reports_null_failure_evidence():
    app = _app()
    client = app.test_client()
    run_id = _run_in_state(app, client, RunStatus.RUNNING, "running-evidence")
    body = client.get(f"/runs/{run_id}", headers=_headers("get-running")).get_json()
    assert body["status"] == "running"
    assert body["failure_code"] is None and body["failure_summary"] is None


def test_failure_evidence_survives_a_read_and_an_exact_replay():
    """Stored evidence, not evidence recomputed per response: the same values
    must come back from GET and from replaying the completion."""
    app = _app()
    client = app.test_client()
    run_id = _run_in_state(app, client, RunStatus.RUNNING, "fail-replay")
    payload = {"status": "failed", "summary": "disk full"}

    first = client.patch(
        f"/runs/{run_id}", json=payload, headers=_headers("end-fail-replay"),
    )
    assert first.status_code == 200, first.get_json()

    fetched = client.get(f"/runs/{run_id}", headers=_headers("get-fail-replay")).get_json()
    assert fetched["failure_code"] == "reported_failed"
    assert fetched["failure_summary"] == "disk full"

    # Same key, same intent -- a replay, answered before any validation.
    replayed = client.patch(
        f"/runs/{run_id}", json=payload, headers=_headers("end-fail-replay"),
    )
    assert replayed.status_code == 200, replayed.get_json()
    assert replayed.get_json()["failure_code"] == "reported_failed"
    assert replayed.get_json()["failure_summary"] == "disk full"


def test_the_run_creation_response_carries_the_failure_fields_as_null():
    """All three Run routes share `_run_body`, so creation gains the fields too.
    A caller can rely on the shape being uniform rather than route-dependent."""
    app = _app()
    client = app.test_client()
    session = client.post(
        "/sessions", json={"agent_name": "codex"}, headers=_headers("s-create-shape"),
    ).get_json()
    created = client.post(
        f"/sessions/{session['session_id']}/runs", json={"objective": "work"},
        headers=_headers("r-create-shape"),
    )
    assert created.status_code == 201, created.get_json()
    body = created.get_json()
    assert "failure_code" in body and body["failure_code"] is None
    assert "failure_summary" in body and body["failure_summary"] is None


def _complete_run_source() -> str:
    source = Path("src/voscus/db/lifecycle_service.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "complete_run":
            return ast.get_source_segment(source, node) or ""
    raise AssertionError("complete_run not found")


def test_the_guarded_update_matches_running_only():
    """The compare-and-swap predicate, pinned exactly.

    It is a concurrency guard, not a transition rule -- the matrix decides which
    transitions are legal. Widening it back to ``IN ('pending','running')`` would
    reintroduce a second, silent copy of the PENDING rule that no behavioural
    test can see.
    """
    body = _complete_run_source()
    assert "AND status = 'running'" in body, (
        "complete_run's compare-and-swap predicate must match RUNNING only"
    )
    assert "status IN (" not in body, (
        "a membership predicate here would duplicate the transition matrix"
    )


def test_complete_run_delegates_every_transition_rule_to_the_matrix():
    """No membership guards of its own, and the validator is actually called.

    Both halves matter: a leftover ``if status not in TERMINAL_RUN_STATUSES``
    would mask a matrix mutation, and deleting the validator call while leaving
    the guards would pass a behavioural sweep while the matrix decided nothing.
    """
    tree = ast.parse(Path("src/voscus/db/lifecycle_service.py").read_text(encoding="utf-8"))
    complete_run = next(
        node for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "complete_run"
    )

    membership_guards = [
        node for node in ast.walk(complete_run)
        if isinstance(node, ast.Compare)
        and any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops)
        and any(
            isinstance(comparator, ast.Name)
            and comparator.id == "TERMINAL_RUN_STATUSES"
            for comparator in node.comparators
        )
    ]
    assert not membership_guards, (
        "complete_run must not re-implement the matrix with a TERMINAL_RUN_STATUSES "
        "membership test -- the table is the sole authority"
    )

    called = {
        node.func.id for node in ast.walk(complete_run)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert "validate_run_transition" in called
    assert "_require_run_terminal_evidence" in called
