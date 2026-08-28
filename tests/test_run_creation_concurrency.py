"""Run creation under genuine concurrency, on separate database connections.

The Session surface has had this coverage since the outer-idempotency work;
Runs had only the *different keys* case. What was missing is the harder half —
several callers arriving with the **same** key at the same moment — which is
exactly the shape a retrying client produces and the one a partial unique index
plus `BEGIN IMMEDIATE` exists to serialize.

Every case here uses one connection per caller. A shared connection would
serialize the work inside SQLite before the code under test ever saw a race, so
the test would pass whether or not the claim held.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from tests.project_provisioning import provision_project
from voscus.db import domain_store
from voscus.db.lifecycle_service import LifecycleConflictError, SessionRunLifecycleService
from voscus.db.store import connect_db, initialize_db
from voscus.domain_model.enums import RunStatus

PROJECT = "concurrency"


def _seed(tmp_path, name="run-concurrency.db"):
    """A database with one Project and one open Session, ready for Runs."""
    db_path = str(tmp_path / name)
    conn = connect_db(db_path)
    try:
        initialize_db(conn)
        provision_project(conn, project_key=PROJECT, agent_ids=("agent-1",))
        session, created = SessionRunLifecycleService(conn).start_session(
            agent_id="agent-1", project_scope=PROJECT, agent_name="codex",
            metadata={}, operation_key="parent-session",
        )
        assert created
        conn.commit()
        return db_path, session
    finally:
        conn.close()


def _start(db_path, session_id, *, key, objective="work", metadata=None):
    """One caller, on its own connection."""
    conn = connect_db(db_path)
    try:
        run, was_created = SessionRunLifecycleService(conn).start_run(
            session_id, agent_id="agent-1", project_scope=PROJECT,
            objective=objective, metadata=metadata or {}, operation_key=key,
        )
        conn.commit()
        return run.run_id, run.status, was_created
    finally:
        conn.close()


def _run_started_events(db_path) -> int:
    conn = connect_db(db_path)
    try:
        return conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE event_type = 'run_started'"
        ).fetchone()[0]
    finally:
        conn.close()


def test_the_same_key_collapses_concurrent_callers_into_one_run(tmp_path):
    """One Run, one event, and every caller holding the same record.

    "One Run" alone is too weak: a second `run_started` for a collapsed creation
    would put a mutation in the canonical ordering that never happened, so the
    event count is asserted as its own fact.
    """
    db_path, session = _seed(tmp_path)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(
            lambda _i: _start(db_path, session.session_id, key="same-key"),
            range(8),
        ))

    run_ids = {run_id for run_id, _status, _created in results}
    assert len(run_ids) == 1, "concurrent callers on one key must share one Run"
    assert sum(1 for _r, _s, created in results if created) == 1, (
        "exactly one caller may perform the creation"
    )
    assert {status for _r, status, _c in results} == {RunStatus.RUNNING}
    assert _run_started_events(db_path) == 1

    verify = connect_db(db_path)
    try:
        assert verify.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 1
    finally:
        verify.close()


def test_the_same_key_with_a_different_payload_yields_one_run_and_a_conflict(tmp_path):
    """A contradictory retry is refused, not silently applied — and the winner
    still exists exactly once."""
    db_path, session = _seed(tmp_path)

    def attempt(index):
        try:
            return ("ok", _start(
                db_path, session.session_id, key="contested",
                objective=f"objective-{index}",
            ))
        except LifecycleConflictError as exc:
            return ("conflict", str(exc))

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(attempt, range(2)))

    kinds = sorted(kind for kind, _payload in outcomes)
    assert kinds == ["conflict", "ok"], outcomes
    verify = connect_db(db_path)
    try:
        assert verify.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 1
        assert verify.execute(
            "SELECT COUNT(*) FROM audit_log WHERE event_type = 'run_started'"
        ).fetchone()[0] == 1
    finally:
        verify.close()


def test_distinct_keys_produce_concurrent_sibling_runs(tmp_path):
    """Voscus records Runs; it does not schedule them.

    Distinct keys must not be collapsed into one another, and nothing may cap,
    serialize, or order the siblings.
    """
    db_path, session = _seed(tmp_path)

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(
            lambda i: _start(db_path, session.session_id, key=f"sibling-{i}",
                             objective=f"stage-{i}"),
            range(6),
        ))

    assert len({run_id for run_id, _s, _c in results}) == 6
    assert all(created for _r, _s, created in results)
    assert {status for _r, status, _c in results} == {RunStatus.RUNNING}

    verify = connect_db(db_path)
    try:
        assert verify.execute(
            "SELECT COUNT(*) FROM runs WHERE session_id = ? AND status = 'running'",
            (session.session_id,),
        ).fetchone()[0] == 6, "sibling Runs must remain concurrently RUNNING"
        assert _run_started_events(db_path) == 6
    finally:
        verify.close()


def test_concurrent_creation_assigns_no_sequence_number_or_ordering(tmp_path):
    """No implicit ordering is invented under contention.

    A sequence number would be the first step toward scheduling semantics, and
    concurrent creation is exactly where an implementation would be tempted to
    allocate one.
    """
    db_path, session = _seed(tmp_path)

    with ThreadPoolExecutor(max_workers=5) as pool:
        list(pool.map(
            lambda i: _start(db_path, session.session_id, key=f"unordered-{i}"),
            range(5),
        ))

    verify = connect_db(db_path)
    try:
        rows = verify.execute(
            "SELECT sequence_number, parent_run_id, retry_of_run_id FROM runs "
            "WHERE session_id = ?", (session.session_id,),
        ).fetchall()
        assert len(rows) == 5
        for row in rows:
            assert row["sequence_number"] is None
            assert row["parent_run_id"] is None
            assert row["retry_of_run_id"] is None
    finally:
        verify.close()


def test_a_replayed_creation_returns_the_stored_run_not_a_rebuilt_one(tmp_path):
    """The replay hands back committed state, byte-identical to what was stored."""
    db_path, session = _seed(tmp_path)
    run_id, _status, created = _start(db_path, session.session_id, key="stored")
    assert created

    verify = connect_db(db_path)
    try:
        before = tuple(verify.execute(
            "SELECT * FROM runs WHERE run_id = ?", (run_id,),
        ).fetchone())
    finally:
        verify.close()

    replay_id, _status, replay_created = _start(db_path, session.session_id, key="stored")
    assert replay_id == run_id and replay_created is False

    verify = connect_db(db_path)
    try:
        after = tuple(verify.execute(
            "SELECT * FROM runs WHERE run_id = ?", (run_id,),
        ).fetchone())
        assert after == before, "a replay must not rewrite the stored Run"
        assert domain_store.load_run(verify, run_id) is not None
    finally:
        verify.close()
