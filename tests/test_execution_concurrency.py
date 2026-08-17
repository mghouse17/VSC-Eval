"""File-backed, two-connection CAS concurrency tests for ExecutionService.

The required deterministic test proves the compare-and-swap database safety
property without scheduler-dependent flakiness. It deliberately drives the
service's own transition primitive (`_load_or_raise` / `_with_changes` /
`_persist_transition`) as white-box seams to recreate the stale load->CAS window
that the public API's internal status reload would otherwise close — a purely
sequential public-API call can never reach the `stale_state` branch.

An optional, barrier-synchronized threaded race (gated by VOSCUS_STRESS=1)
provides real concurrency stress coverage; it is skipped by default so it can
never flake CI.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
from datetime import UTC, datetime

import pytest

from tests.factories import make_action, make_policy_set
from voscus.db.audit_hash import verify_audit_chain
from voscus.db.errors import (
    ExecutionAttemptConflictError,
    ExecutionStaleStateError,
    ExecutionTransitionError,
)
from voscus.db.execution_service import ExecutionService
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db, initialize_db
from voscus.domain_model.enums import ExecutionStatus
from voscus.engine.orchestrator import evaluate_action

WINNER_NOW = datetime(2026, 7, 22, 12, 0, 5, tzinfo=UTC)
STALE_NOW = datetime(2026, 7, 22, 12, 0, 9, tzinfo=UTC)


def _seed_authorized(conn: sqlite3.Connection) -> str:
    """Create an ALLOW execution and drive it to AUTHORIZED on conn; return its id."""
    db = DatabaseService(conn)
    esvc = ExecutionService(conn)
    action = make_action(id=uuid.uuid4())
    result = evaluate_action(action=action, policy_set=make_policy_set())
    aid, did, esc = db.persist_evaluation(action=action, evaluation=result, request_id="seed")
    assert esc is None
    execution = esvc.create_execution(
        action_id=aid, decision_id=did, executor_type="connector", executor_id="gh1",
        request_id="r-seed", idempotency_key="idem-concurrency-seed",
    )
    esvc.authorize_execution(execution.execution_id, now=WINNER_NOW)
    return execution.execution_id


def _seed_allow_decision(conn: sqlite3.Connection) -> tuple[str, str]:
    """Persist one ALLOW Action/Decision pair without creating an Execution."""
    db = DatabaseService(conn)
    action = make_action(id=uuid.uuid4())
    result = evaluate_action(action=action, policy_set=make_policy_set())
    action_id, decision_id, escalation = db.persist_evaluation(
        action=action, evaluation=result, request_id="seed-root-race",
    )
    assert escalation is None
    return action_id, decision_id


def _exec_events(conn: sqlite3.Connection, execution_id: str) -> list[tuple[str, dict]]:
    """Return (event_type, metadata) for every audit row referencing execution_id.

    Filters on metadata_json.execution_id parsed in Python (no reliance on the
    SQLite JSON1 extension).
    """
    rows = conn.execute("SELECT event_type, metadata_json FROM audit_log").fetchall()
    events: list[tuple[str, dict]] = []
    for row in rows:
        if row["metadata_json"] is None:
            continue
        meta = json.loads(row["metadata_json"])
        if isinstance(meta, dict) and meta.get("execution_id") == execution_id:
            events.append((row["event_type"], meta))
    return events


def test_cas_two_connection_stale_transition_rejected(tmp_path):
    """Deterministic CAS proof: two connections, two ExecutionService instances.

    Both load AUTHORIZED; caller 1 commits AUTHORIZED->EXECUTING; caller 2 submits
    its transition using its stale expected status and is rejected via the
    compare-and-swap. The winner's state is not overwritten, both connections
    observe the same committed EXECUTING state, and both the accepted and the
    stale rejection audit events are present with a valid chain.

    Deliberately drives the service's transition primitive with a stale, already
    loaded execution (white-box seam) to recreate the load->CAS race window that
    the public API's internal reload would otherwise close.
    """
    # pylint: disable=protected-access,too-many-locals
    db_path = tmp_path / "cas_deterministic.db"
    conn1 = connect_db(str(db_path))
    initialize_db(conn1)
    conn1.execute("PRAGMA busy_timeout = 10000")
    esvc1 = ExecutionService(conn1)
    execution_id = _seed_authorized(conn1)

    conn2 = connect_db(str(db_path))
    conn2.execute("PRAGMA busy_timeout = 10000")
    esvc2 = ExecutionService(conn2)

    # Both callers load the same AUTHORIZED execution before either mutates it.
    stale = esvc2._load_or_raise(execution_id)
    assert stale.status is ExecutionStatus.AUTHORIZED

    # Caller 1 (public API) wins the transition with WINNER_NOW.
    winner = esvc1.start_execution(execution_id, now=WINNER_NOW)
    assert winner.status is ExecutionStatus.EXECUTING

    # Caller 2 submits the transition using its stale expected status (distinct
    # STALE_NOW) -> CAS matches zero rows -> stale rejection.
    target = esvc2._with_changes(stale, status=ExecutionStatus.EXECUTING, started_at=STALE_NOW)
    with pytest.raises(ExecutionTransitionError):
        esvc2._persist_transition(stale, target, actor="worker-2", request_id="w2")

    # Both connections observe the SAME committed EXECUTING state, with the
    # WINNER's timestamp (proving the stale submission did not overwrite it).
    for esvc in (esvc1, esvc2):
        got = esvc.get_execution(execution_id)
        assert got.status is ExecutionStatus.EXECUTING
        assert got.started_at == WINNER_NOW

    # Exactly one accepted AUTHORIZED->EXECUTING event and exactly one stale
    # rejection event for this execution_id; audit chain valid from both conns.
    for conn in (conn1, conn2):
        events = _exec_events(conn, execution_id)
        accepted = [
            m for event_type, m in events
            if event_type == "execution_transitioned"
            and m.get("previous_status") == "authorized"
            and m.get("new_status") == "executing"
        ]
        rejected = [
            m for event_type, m in events
            if event_type == "execution_transition_rejected"
            and m.get("reason_code") == "stale_state"
        ]
        assert len(accepted) == 1
        assert len(rejected) == 1
        assert verify_audit_chain(conn).valid is True

    conn1.close()
    conn2.close()


def test_cas_loser_raises_typed_stale_state_error(tmp_path):
    """The deterministic CAS loser raises ExecutionStaleStateError carrying the
    stable ``stale_execution_state`` code — so the HTTP mapper can distinguish it
    from an ordinary invalid transition WITHOUT parsing the message. Still a
    subclass of ExecutionTransitionError (backward compatible)."""
    # pylint: disable=protected-access
    db_path = tmp_path / "cas_typed.db"
    conn1 = connect_db(str(db_path))
    initialize_db(conn1)
    conn1.execute("PRAGMA busy_timeout = 10000")
    esvc1 = ExecutionService(conn1)
    execution_id = _seed_authorized(conn1)

    conn2 = connect_db(str(db_path))
    conn2.execute("PRAGMA busy_timeout = 10000")
    esvc2 = ExecutionService(conn2)

    stale = esvc2._load_or_raise(execution_id)
    esvc1.start_execution(execution_id, now=WINNER_NOW)
    target = esvc2._with_changes(stale, status=ExecutionStatus.EXECUTING, started_at=STALE_NOW)

    with pytest.raises(ExecutionStaleStateError) as exc_info:
        esvc2._persist_transition(stale, target, actor="worker-2", request_id="w2")
    assert exc_info.value.code == "stale_execution_state"
    assert isinstance(exc_info.value, ExecutionTransitionError)

    conn1.close()
    conn2.close()


def test_concurrent_different_keys_cannot_fork_one_decision(tmp_path):
    """Two simultaneous caller keys still produce one root attempt."""
    db_path = tmp_path / "root_attempt_race.db"
    setup_conn = connect_db(str(db_path))
    initialize_db(setup_conn)
    setup_conn.execute("PRAGMA journal_mode = WAL")
    action_id, decision_id = _seed_allow_decision(setup_conn)
    setup_conn.close()

    barrier = threading.Barrier(2)
    results: list[tuple[str, object]] = []
    lock = threading.Lock()

    def worker(key: str) -> None:
        conn = connect_db(str(db_path))
        conn.execute("PRAGMA busy_timeout = 10000")
        try:
            barrier.wait()
            execution = ExecutionService(conn).create_execution(
                action_id=action_id,
                decision_id=decision_id,
                executor_type="connector",
                executor_id="gh1",
                request_id=f"req-{key}",
                idempotency_key=key,
            )
            outcome: tuple[str, object] = ("ok", execution)
        except Exception as exc:  # pylint: disable=broad-except
            outcome = ("err", exc)
        finally:
            conn.close()
        with lock:
            results.append(outcome)

    threads = [
        threading.Thread(target=worker, args=(f"idem-root-race-{index}",))
        for index in range(2)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    successes = [value for kind, value in results if kind == "ok"]
    errors = [value for kind, value in results if kind == "err"]
    assert len(successes) == 1, results
    assert len(errors) == 1, results
    assert isinstance(errors[0], ExecutionAttemptConflictError), results

    verify_conn = connect_db(str(db_path))
    assert verify_conn.execute(
        "SELECT COUNT(*) FROM executions WHERE decision_id = ?", (decision_id,)
    ).fetchone()[0] == 1
    assert verify_conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE event_type = 'execution_recorded'"
    ).fetchone()[0] == 1
    assert verify_audit_chain(verify_conn).valid is True
    verify_conn.close()


@pytest.mark.skipif(
    os.getenv("VOSCUS_STRESS") != "1",
    reason="optional threaded concurrency stress; run with VOSCUS_STRESS=1",
)
def test_cas_threaded_race_stress(tmp_path):  # pylint: disable=too-many-locals
    """Optional barrier-synchronized threaded race (excluded by default).

    Two workers, each owning its own connection + ExecutionService, race the
    public start_execution(). Exactly one wins; exactly one is rejected; any
    other exception fails the test.
    """
    db_path = tmp_path / "cas_threaded.db"
    setup_conn = connect_db(str(db_path))
    initialize_db(setup_conn)
    # WAL enabled ONCE here (persists in the DB file); workers never change it.
    setup_conn.execute("PRAGMA journal_mode = WAL")
    execution_id = _seed_authorized(setup_conn)

    barrier = threading.Barrier(2)
    results: list[tuple[str, object]] = []
    lock = threading.Lock()

    def worker() -> None:
        conn = connect_db(str(db_path))
        conn.execute("PRAGMA busy_timeout = 10000")
        esvc = ExecutionService(conn)
        try:
            barrier.wait()
            out = esvc.start_execution(execution_id, now=WINNER_NOW)
            with lock:
                results.append(("ok", out))
        except Exception as exc:  # pylint: disable=broad-except
            with lock:
                results.append(("err", exc))
        finally:
            conn.close()

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    oks = [payload for kind, payload in results if kind == "ok"]
    errs = [payload for kind, payload in results if kind == "err"]
    assert len(oks) == 1, f"expected exactly one success, got {results!r}"
    assert len(errs) == 1, f"expected exactly one error, got {results!r}"
    # Any exception other than ExecutionTransitionError (e.g. "database is
    # locked") fails the test.
    assert isinstance(errs[0], ExecutionTransitionError), f"unexpected exception: {errs[0]!r}"
    assert oks[0].status is ExecutionStatus.EXECUTING  # type: ignore[attr-defined]

    verify_conn = connect_db(str(db_path))
    assert ExecutionService(verify_conn).get_execution(execution_id).status is (
        ExecutionStatus.EXECUTING
    )
    events = _exec_events(verify_conn, execution_id)
    accepted = [
        m for event_type, m in events
        if event_type == "execution_transitioned" and m.get("new_status") == "executing"
    ]
    rejected = [m for event_type, m in events if event_type == "execution_transition_rejected"]
    assert len(accepted) == 1
    assert len(rejected) == 1
    assert rejected[0].get("reason_code") in {"stale_state", "invalid_transition"}
    assert verify_audit_chain(verify_conn).valid is True
    verify_conn.close()
