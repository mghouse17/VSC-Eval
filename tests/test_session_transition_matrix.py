"""The Session transition matrix, stated as a test rather than as prose.

Every ordered pair of the six Session statuses is enumerated and classified.
That is the point: "terminal states cannot transition" is a sentence, and a
sentence cannot fail. Thirty-six parametrised cases can.

Three axes are kept apart on purpose, because collapsing any two of them is how
this contract goes wrong:

**Transition** -- is this edge in the graph? Refused with ``409
invalid_lifecycle_transition``. Every matrix case below supplies *valid*
evidence for its target, so it is testing the edge and nothing else.

**Evidence** -- does this terminal outcome carry the reason it needs? Refused
with ``400 invalid_request``, because a missing required field is a malformed
request, not a lifecycle conflict. Asserted separately.

**Replay** -- is this the same request arriving twice? Identified by the
operation KEY, never by the resulting status, and answered *before* either
validation above. So ``completed -> completed`` is simultaneously forbidden as a
transition and legal as a replay, and which one you get depends entirely on the
idempotency key you present. Both are asserted.
"""

from __future__ import annotations

import itertools

import pytest

from tests.project_provisioning import provision_for_app, provision_project
from voscus.app import create_app
from voscus.config import Config
from voscus.db import domain_store
from voscus.db.audit_hash import verify_audit_chain
from voscus.db.lifecycle_service import (
    SessionHasRunningRunsError,
    SessionRunLifecycleService,
    _fingerprint,
)
from voscus.db.store import connect_db, initialize_db
from voscus.domain_model.action import ActorRef
from voscus.domain_model.enums import (
    TERMINAL_SESSION_STATUSES,
    ActorType,
    RunStatus,
    SessionStatus,
)
from voscus.domain_model.lifecycle_transitions import ALLOWED_SESSION_TRANSITIONS
from voscus.domain_model.run import Run
from voscus.domain_model.session import Session

ALL_STATUSES = tuple(SessionStatus)

# Terminal outcomes whose meaning is lost without a stated reason. Kept here as
# a literal rather than imported, so a change to the production set has to be
# mirrored deliberately instead of silently agreeing with itself.
NEEDS_REASON = {SessionStatus.FAILED, SessionStatus.CANCELLED}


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


def _body(target: SessionStatus) -> dict:
    """A request body carrying valid evidence for ``target``.

    The matrix is about edges, so every case must clear the evidence rule --
    otherwise half the table would be measuring the wrong thing.
    """
    body: dict[str, object] = {"status": target.value}
    if target in NEEDS_REASON:
        body["summary"] = f"reason for {target.value}"
    return body


def _events(conn, session_id: str) -> list[str]:
    return [
        row["event_type"] for row in conn.execute(
            "SELECT event_type, metadata_json FROM audit_log "
            "WHERE metadata_json LIKE ? ORDER BY rowid ASC",
            (f'%"{session_id}"%',),
        ).fetchall()
    ]


def _session_in_state(app, client, state: SessionStatus, tag: str) -> str:
    """Return the id of a Session committed in ``state``.

    PENDING is built directly through the persistence primitive. No Phase 2
    writer produces it and there is no activation operation, so a fixture is the
    only way it can exist -- which is exactly the compatibility case the value is
    retained for.
    """
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    if state is SessionStatus.PENDING:
        project_id = conn.execute(
            "SELECT project_id FROM project_keys WHERE project_key = 'proj'"
        ).fetchone()["project_id"]
        session = Session(
            project_id=project_id, source="api", status=SessionStatus.PENDING,
            actor=ActorRef(
                actor_type=ActorType.AGENT, actor_id="agent-1", agent_name="codex",
            ),
        )
        with conn:
            domain_store.insert_session(conn, session)
            conn.execute(
                """UPDATE sessions SET owner_agent_id = ?, project_scope = ?,
                          create_idempotency_key = ?, create_fingerprint = ?
                   WHERE session_id = ?""",
                ("agent-1", "proj", f"pending-{tag}", "fp", session.session_id),
            )
        return session.session_id

    created = client.post(
        "/sessions", json={"agent_name": "codex"},
        headers=_headers(f"start-{tag}"),
    )
    assert created.status_code == 201, created.get_json()
    session_id = created.get_json()["session_id"]
    if state is SessionStatus.ACTIVE:
        return session_id

    ended = client.patch(
        f"/sessions/{session_id}", json=_body(state),
        headers=_headers(f"end-{tag}"),
    )
    assert ended.status_code == 200, ended.get_json()
    assert ended.get_json()["status"] == state.value
    return session_id


# --- the matrix -------------------------------------------------------------


@pytest.mark.parametrize(
    "source,target",
    list(itertools.product(ALL_STATUSES, ALL_STATUSES)),
    ids=lambda value: value.value if isinstance(value, SessionStatus) else str(value),
)
def test_every_ordered_status_pair_is_classified(source, target):
    """All 36 pairs, each attempted under a FRESH operation key.

    The fresh key matters: it makes every case a genuinely new request, so
    ``completed -> completed`` is measured as the transition it claims to be
    rather than being answered by the replay path.
    """
    app = _app()
    client = app.test_client()
    session_id = _session_in_state(app, client, source, f"{source.value}-{target.value}")

    response = client.patch(
        f"/sessions/{session_id}", json=_body(target),
        headers=_headers(f"attempt-{source.value}-{target.value}"),
    )

    allowed = target in ALLOWED_SESSION_TRANSITIONS[source]
    if allowed:
        assert response.status_code == 200, response.get_json()
        assert response.get_json()["status"] == target.value
    else:
        assert response.status_code == 409, response.get_json()
        assert response.get_json()["error"]["code"] == "invalid_lifecycle_transition"
        # A refused transition changes nothing.
        assert app.config["VOSCUS_DB_SERVICE"].connection.execute(
            "SELECT status FROM sessions WHERE session_id = ?", (session_id,),
        ).fetchone()["status"] == source.value


def test_the_matrix_is_exactly_active_to_terminal():
    """The shape of the graph, asserted independently of the 36 cases.

    A parametrised sweep proves each cell; this proves the table as a whole, so
    an edge added to the matrix AND to the sweep's expectations still fails here.
    """
    assert set(ALLOWED_SESSION_TRANSITIONS) == set(SessionStatus)
    assert ALLOWED_SESSION_TRANSITIONS[SessionStatus.ACTIVE] == TERMINAL_SESSION_STATUSES
    assert ALLOWED_SESSION_TRANSITIONS[SessionStatus.PENDING] == frozenset(), (
        "PENDING is a compatibility value with no activation operation behind it"
    )
    for terminal in TERMINAL_SESSION_STATUSES:
        assert ALLOWED_SESSION_TRANSITIONS[terminal] == frozenset(), terminal


# --- vocabulary -------------------------------------------------------------


def test_the_status_vocabulary_is_exactly_these_six_values():
    assert {status.value for status in SessionStatus} == {
        "pending", "active", "completed", "failed", "cancelled", "expired",
    }


@pytest.mark.parametrize("forbidden", ["paused", "timed_out", "unknown"])
def test_the_rejected_statuses_are_absent_from_enum_and_schema(forbidden, tmp_path):
    """Rejected in 10.3, and still rejected -- at both layers.

    The enum and the CHECK constraint are separate authorities; a value could be
    added to one without the other, so both are asserted.
    """
    assert forbidden not in {status.value for status in SessionStatus}

    conn = connect_db(str(tmp_path / "vocab.db"))
    try:
        initialize_db(conn)
        project_id = provision_project(conn, project_key="v", agent_ids=("agent-1",))
        with pytest.raises(Exception) as caught:
            with conn:
                conn.execute(
                    """INSERT INTO sessions
                       (session_id, project_id, actor_json, source, status, started_at)
                       VALUES (?, ?, '{}', 'api', ?, '2026-01-01T00:00:00+00:00')""",
                    (f"s-{forbidden}", project_id, forbidden),
                )
        assert "CHECK" in str(caught.value) or "constraint" in str(caught.value).lower()
    finally:
        conn.close()


def test_a_pending_session_stays_readable_through_the_agent_surface():
    """PENDING is reserved, not removed: it must still round-trip."""
    app = _app()
    client = app.test_client()
    session_id = _session_in_state(app, client, SessionStatus.PENDING, "readable")
    fetched = client.get(
        f"/sessions/{session_id}",
        headers={"X-Voscus-API-Key": "key-1", "X-Voscus-Project-Key": "proj"},
    )
    assert fetched.status_code == 200
    assert fetched.get_json()["status"] == "pending"


# --- terminal evidence ------------------------------------------------------


@pytest.mark.parametrize("target", sorted(NEEDS_REASON, key=lambda s: s.value))
def test_failed_and_cancelled_require_a_stated_reason(target):
    """A 400, deliberately -- a missing field is not a lifecycle conflict.

    Getting this wrong in either direction is silent: a 409 would tell the caller
    the Session is closed when it is open, and letting it through would leave a
    terminal record whose meaning nobody can reconstruct.
    """
    app = _app()
    client = app.test_client()
    for index, summary in enumerate((None, "", "   ", "\t\n ")):
        session_id = _session_in_state(
            app, client, SessionStatus.ACTIVE, f"evidence-{target.value}-{index}",
        )
        body: dict[str, object] = {"status": target.value}
        if summary is not None:
            body["summary"] = summary
        response = client.patch(
            f"/sessions/{session_id}", json=body,
            headers=_headers(f"evidence-{target.value}-{index}"),
        )
        assert response.status_code == 400, (summary, response.get_json())
        assert response.get_json()["error"]["code"] == "invalid_request"
        assert app.config["VOSCUS_DB_SERVICE"].connection.execute(
            "SELECT status FROM sessions WHERE session_id = ?", (session_id,),
        ).fetchone()["status"] == "active", "a refused request must not transition"


@pytest.mark.parametrize("target", ["completed", "expired"])
def test_completed_and_expired_need_no_reason(target):
    """Not every ending has a story. EXPIRED is written by the future reaper,
    which has no caller to ask, and a Session that simply finished is legitimate
    history without a summary."""
    app = _app()
    client = app.test_client()
    session_id = _session_in_state(app, client, SessionStatus.ACTIVE, f"bare-{target}")
    response = client.patch(
        f"/sessions/{session_id}", json={"status": target},
        headers=_headers(f"bare-{target}"),
    )
    assert response.status_code == 200, response.get_json()
    assert response.get_json()["status"] == target


def test_a_required_summary_is_stored_and_fingerprinted_unstripped():
    """Only the emptiness CHECK strips.

    Normalizing before hashing would make two genuinely different requests share
    a fingerprint, so a retry carrying different text would replay as the first
    one instead of conflicting.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session_id = _session_in_state(app, client, SessionStatus.ACTIVE, "unstripped")
    padded = "  the reason  "
    response = client.patch(
        f"/sessions/{session_id}", json={"status": "failed", "summary": padded},
        headers=_headers("unstripped"),
    )
    assert response.status_code == 200, response.get_json()
    row = conn.execute(
        "SELECT summary, failure_summary, failure_code, completion_fingerprint "
        "FROM sessions WHERE session_id = ?", (session_id,),
    ).fetchone()
    assert row["summary"] == padded, "the caller's exact bytes are stored"
    assert row["failure_summary"] == padded
    assert row["failure_code"] == "reported_failed"
    assert row["completion_fingerprint"] == _fingerprint(
        "complete_session",
        {"session_id": session_id, "status": "failed", "summary": padded},
    )


def test_a_completed_session_carries_no_failure_evidence():
    """Contradictory combinations stay impossible."""
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session_id = _session_in_state(app, client, SessionStatus.ACTIVE, "clean")
    client.patch(
        f"/sessions/{session_id}", json={"status": "completed", "summary": "done"},
        headers=_headers("clean"),
    )
    row = conn.execute(
        "SELECT failure_code, failure_summary FROM sessions WHERE session_id = ?",
        (session_id,),
    ).fetchone()
    assert row["failure_code"] is None and row["failure_summary"] is None
    assert domain_store.load_session(conn, session_id).status is SessionStatus.COMPLETED


# --- replay -----------------------------------------------------------------


def test_an_exact_replay_returns_the_record_and_emits_no_second_event():
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session_id = _session_in_state(app, client, SessionStatus.ACTIVE, "replay")

    first = client.patch(
        f"/sessions/{session_id}", json={"status": "failed", "summary": "boom"},
        headers=_headers("replay-key"),
    )
    assert first.status_code == 200
    events_before = _events(conn, session_id)

    for _ in range(3):
        replay = client.patch(
            f"/sessions/{session_id}", json={"status": "failed", "summary": "boom"},
            headers=_headers("replay-key"),
        )
        assert replay.status_code == 200, replay.get_json()
        assert replay.get_json()["completed_at"] == first.get_json()["completed_at"]
    assert _events(conn, session_id) == events_before


def test_the_same_terminal_status_under_a_new_key_is_refused():
    """The defect this rule exists to close.

    Identifying a replay by "the stored status already equals the requested one"
    means a brand-new request can re-assert a settled outcome and be told it
    succeeded -- which is precisely what "terminal states have no outgoing
    transitions" denies. Replay is identified by the KEY.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session_id = _session_in_state(app, client, SessionStatus.ACTIVE, "newkey")
    client.patch(
        f"/sessions/{session_id}", json={"status": "completed", "summary": "done"},
        headers=_headers("first-key"),
    )
    events_before = _events(conn, session_id)

    refused = client.patch(
        f"/sessions/{session_id}", json={"status": "completed", "summary": "done"},
        headers=_headers("a-different-key"),
    )
    assert refused.status_code == 409, refused.get_json()
    assert refused.get_json()["error"]["code"] == "invalid_lifecycle_transition"
    assert _events(conn, session_id) == events_before


def test_the_same_key_with_a_changed_payload_conflicts():
    app = _app()
    client = app.test_client()
    session_id = _session_in_state(app, client, SessionStatus.ACTIVE, "conflict")
    client.patch(
        f"/sessions/{session_id}", json={"status": "failed", "summary": "first"},
        headers=_headers("shared-key"),
    )
    conflict = client.patch(
        f"/sessions/{session_id}", json={"status": "failed", "summary": "second"},
        headers=_headers("shared-key"),
    )
    assert conflict.status_code == 409, conflict.get_json()
    assert conflict.get_json()["error"]["code"] == "idempotency_conflict"


def test_a_session_completed_before_the_evidence_rule_still_replays():
    """Why replay is decided BEFORE evidence validation.

    A record written when ``failed`` needed no summary must still be retrievable
    by the key that wrote it. Validating a replay against a rule the record
    predates would mean a client that lost a response could never recover it --
    the row is history, and history does not get re-validated.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session_id = _session_in_state(app, client, SessionStatus.ACTIVE, "historical")

    # A row exactly as the pre-rule writer would have left it: FAILED, no
    # summary, with the fingerprint that writer computed.
    legacy_fingerprint = _fingerprint(
        "complete_session",
        {"session_id": session_id, "status": "failed", "summary": None},
    )
    started_at = conn.execute(
        "SELECT started_at FROM sessions WHERE session_id = ?", (session_id,),
    ).fetchone()["started_at"]
    with conn:
        conn.execute(
            """UPDATE sessions
               SET status = 'failed', ended_at = ?,
                   failure_code = 'reported_failed', failure_summary = NULL,
                   summary = NULL, completion_idempotency_key = ?,
                   completion_fingerprint = ?
               WHERE session_id = ?""",
            (started_at, "legacy-key", legacy_fingerprint, session_id),
        )
    events_before = _events(conn, session_id)

    replay = client.patch(
        f"/sessions/{session_id}", json={"status": "failed"},
        headers=_headers("legacy-key"),
    )
    assert replay.status_code == 200, replay.get_json()
    assert replay.get_json()["status"] == "failed"
    assert replay.get_json()["summary"] is None
    assert _events(conn, session_id) == events_before


# --- the child-Run rule -----------------------------------------------------


@pytest.mark.parametrize("open_status", ["running", "pending"])
def test_completing_a_session_is_refused_while_a_child_run_is_open(open_status, tmp_path):
    """Both non-terminal Run states, not just RUNNING.

    A PENDING Run is equally unfinished. Testing only RUNNING would let the guard
    be narrowed to ``status = 'running'`` without anything failing -- which is
    exactly the mutation this case exists to kill.
    """
    conn = connect_db(str(tmp_path / f"child-{open_status}.db"))
    try:
        initialize_db(conn)
        provision_project(conn, project_key="child", agent_ids=("agent-1",))
        service = SessionRunLifecycleService(conn)
        session, _ = service.start_session(
            agent_id="agent-1", project_scope="child", agent_name="codex",
            metadata={}, operation_key="child-session",
        )
        if open_status == "running":
            run, _ = service.start_run(
                session.session_id, agent_id="agent-1", project_scope="child",
                objective="work", metadata={}, operation_key="child-run",
            )
            run_id = run.run_id
        else:
            reserved = Run(
                project_id=session.project_id, session_id=session.session_id,
                run_type="agent_task", status=RunStatus.PENDING, initiated_by="agent-1",
            )
            with conn:
                domain_store.insert_run(conn, reserved)
            run_id = reserved.run_id
        conn.commit()

        with pytest.raises(SessionHasRunningRunsError):
            service.complete_session(
                session.session_id, agent_id="agent-1", project_scope="child",
                status=SessionStatus.COMPLETED, summary="done",
                operation_key="too-early",
            )
        assert domain_store.load_session(
            conn, session.session_id,
        ).status is SessionStatus.ACTIVE

        # Closing the Run unblocks the Session.
        with conn:
            # Stamped "now" in canonical form rather than a fixed past
            # constant. Migration 041 refuses a completed_at that precedes
            # started_at, and equally refuses a terminal status carrying no
            # completed_at -- which a PENDING child (started_at IS NULL) would
            # hit if the value were copied from its own start.
            conn.execute(
                "UPDATE runs SET status = 'succeeded', "
                "completed_at = strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now') "
                "WHERE run_id = ?",
                (run_id,),
            )
        completed, _ = service.complete_session(
            session.session_id, agent_id="agent-1", project_scope="child",
            status=SessionStatus.COMPLETED, summary="done", operation_key="now-ok",
        )
        conn.commit()
        assert completed.status is SessionStatus.COMPLETED
    finally:
        conn.close()


@pytest.mark.parametrize("terminal", ["failed", "cancelled", "expired"])
def test_abnormal_termination_is_permitted_with_an_open_child_run(terminal):
    """Only COMPLETED is gated.

    Failing, cancelling or expiring a Session claims nothing about its children
    having finished. Gating those too would leave the future reaper unable to
    close an abandoned Session whose Runs were abandoned with it, and the only
    way out would be cascade cancellation -- orchestration this layer does not do.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session_id = _session_in_state(app, client, SessionStatus.ACTIVE, f"abnormal-{terminal}")
    run = client.post(
        f"/sessions/{session_id}/runs", json={"objective": "still going"},
        headers=_headers(f"abnormal-run-{terminal}"),
    )
    assert run.status_code == 201

    ended = client.patch(
        f"/sessions/{session_id}", json=_body(SessionStatus(terminal)),
        headers=_headers(f"abnormal-end-{terminal}"),
    )
    assert ended.status_code == 200, ended.get_json()

    # The child Run is untouched -- no cascade -- and can still be closed, so the
    # history remains completable.
    assert conn.execute(
        "SELECT status FROM runs WHERE run_id = ?", (run.get_json()["run_id"],),
    ).fetchone()["status"] == "running"
    closed = client.patch(
        # Cancelling a Run now requires a stated reason (phase2-scope.md 7).
        # Supplied so this stays a test about Session cascade rather than about
        # Run evidence, which has its own coverage.
        f"/runs/{run.get_json()['run_id']}",
        json={"status": "cancelled", "summary": "session ended first"},
        headers=_headers(f"abnormal-close-{terminal}"),
    )
    assert closed.status_code == 200, closed.get_json()


def test_the_child_run_rule_is_consistency_not_scheduling():
    """Voscus governs execution; it does not serialize it.

    A guard on completion could easily be mistaken for -- or quietly grow into --
    a concurrency limit. Sibling Runs must still start freely while another runs.
    """
    app = _app()
    client = app.test_client()
    conn = app.config["VOSCUS_DB_SERVICE"].connection
    session_id = _session_in_state(app, client, SessionStatus.ACTIVE, "siblings")
    for index in range(3):
        started = client.post(
            f"/sessions/{session_id}/runs", json={"objective": f"work-{index}"},
            headers=_headers(f"sibling-{index}"),
        )
        assert started.status_code == 201, started.get_json()
        assert started.get_json()["status"] == "running"
    assert conn.execute(
        "SELECT COUNT(*) FROM runs WHERE session_id = ? AND status = 'running'",
        (session_id,),
    ).fetchone()[0] == 3


# --- atomicity --------------------------------------------------------------


def test_a_failed_audit_append_rolls_the_transition_back(tmp_path, monkeypatch):
    """A lifecycle state without canonical ordering evidence is not acceptable.

    Read back through a FRESH connection, because the mutating connection could
    otherwise report a value that never committed.
    """
    db_path = str(tmp_path / "session-atomic.db")
    conn = connect_db(db_path)
    try:
        initialize_db(conn)
        provision_project(conn, project_key="atomic", agent_ids=("agent-1",))
        service = SessionRunLifecycleService(conn)
        session, _ = service.start_session(
            agent_id="agent-1", project_scope="atomic", agent_name="codex",
            metadata={}, operation_key="atomic-session",
        )
        conn.commit()

        def boom(*_args, **_kwargs):
            raise RuntimeError("injected audit failure")

        monkeypatch.setattr("voscus.db.lifecycle_service.append_audit_event", boom)
        with pytest.raises(RuntimeError, match="injected audit failure"):
            service.complete_session(
                session.session_id, agent_id="agent-1", project_scope="atomic",
                status=SessionStatus.COMPLETED, summary="done",
                operation_key="atomic-complete",
            )
    finally:
        conn.close()

    fresh = connect_db(db_path)
    try:
        row = fresh.execute(
            "SELECT status, ended_at, completion_idempotency_key FROM sessions "
            "WHERE session_id = ?", (session.session_id,),
        ).fetchone()
        assert row["status"] == "active", "the transition must roll back with its evidence"
        assert row["ended_at"] is None
        assert row["completion_idempotency_key"] is None
        assert fresh.execute(
            "SELECT COUNT(*) FROM audit_log WHERE event_type = 'session_completed'"
        ).fetchone()[0] == 0
        assert verify_audit_chain(fresh).valid is True
    finally:
        fresh.close()
