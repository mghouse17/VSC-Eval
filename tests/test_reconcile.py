"""Reconciler: automatic recovery for stranded operations (audit P1-06, P1-14).

The audit found no recovery worker at all, so a crash could leave an execution
in ``executing`` and a ledger claim active indefinitely. These tests pin the
recovery behaviour and, just as importantly, the things it must NOT do: it never
re-dispatches, and it never records ``unknown`` for an operation that provably
never dispatched.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from voscus.db.migration_runner import MigrationError
from voscus.db.operation_ledger import (
    LedgerStatus,
    claim,
    load,
    release,
    transition,
)
from voscus.db.store import connect_db, initialize_db
from voscus.reconcile import (
    HEARTBEAT_TABLE,
    Reconciler,
    SweepResult,
    main,
)

NOW = datetime(2026, 7, 31, 12, 0, 0, tzinfo=timezone.utc)


@pytest.fixture(name="conn")
def _conn(tmp_path):
    connection = connect_db(str(tmp_path / "recon.db"))
    initialize_db(connection)
    yield connection
    connection.close()


class _Clock:
    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs) -> None:
        self.now += timedelta(**kwargs)


def _claim(conn, *, key="k1", owner="worker-a", now=NOW, **kwargs):
    return claim(
        conn, principal_id="agent-1", project_id="proj",
        operation="guarded_files.write", idempotency_key=key,
        request_fingerprint="fp", actor_id="agent-1", lease_owner=owner,
        now=now, **kwargs,
    )


def _reload(conn, key="k1"):
    return load(
        conn, principal_id="agent-1", project_id="proj",
        operation="guarded_files.write", idempotency_key=key,
    )


# ---------------------------------------------------------------------------
# Schema gate: the reconciler is a designated non-migrator
# ---------------------------------------------------------------------------


def test_reconciler_waits_for_migrations(tmp_path):
    """It must refuse to operate against an older schema rather than racing."""
    conn = connect_db(str(tmp_path / "bare.db"))
    try:
        conn.execute(
            "CREATE TABLE schema_migrations ("
            " version TEXT PRIMARY KEY, applied_at TEXT)"
        )
        conn.commit()
        objects_before = conn.execute(
            "SELECT type, name, sql FROM sqlite_master ORDER BY type, name"
        ).fetchall()
        reconciler = Reconciler(conn)
        with pytest.raises(MigrationError, match="does not migrate"):
            reconciler.require_schema()
        objects_after = conn.execute(
            "SELECT type, name, sql FROM sqlite_master ORDER BY type, name"
        ).fetchall()
        assert objects_after == objects_before
        assert conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (HEARTBEAT_TABLE,),
        ).fetchone() is None
    finally:
        conn.close()


def test_reconciler_accepts_a_current_schema(conn):
    Reconciler(conn).require_schema()  # does not raise


# ---------------------------------------------------------------------------
# Health is a recent successful sweep, not a running process
# ---------------------------------------------------------------------------


def test_reconciler_healthcheck_fails_before_any_sweep(conn):
    clock = _Clock(NOW)
    reconciler = Reconciler(conn, clock=clock)
    assert reconciler.last_successful_sweep() is None
    assert reconciler.is_healthy(max_age_seconds=60) is False


def test_reconciler_healthcheck_fails_on_stale_sweep_not_liveness(conn):
    """A hung-but-running process must fail the check."""
    clock = _Clock(NOW)
    reconciler = Reconciler(conn, clock=clock)
    reconciler.run_once()
    assert reconciler.is_healthy(max_age_seconds=60) is True

    # The process is still alive, but it has stopped sweeping.
    clock.advance(minutes=10)
    assert reconciler.is_healthy(max_age_seconds=60) is False


def test_successful_sweep_is_recorded_with_counts(conn):
    clock = _Clock(NOW)
    reconciler = Reconciler(conn, clock=clock)
    reconciler.run_once()
    row = conn.execute(
        f"SELECT last_success_at, last_result_json FROM {HEARTBEAT_TABLE}"
    ).fetchone()
    assert row[0] is not None
    assert "scanned" in row[1]


# ---------------------------------------------------------------------------
# Sweep dispositions
# ---------------------------------------------------------------------------


def test_live_lease_is_left_alone(conn):
    _claim(conn, lease_seconds=3600)
    result = Reconciler(conn, clock=_Clock(NOW)).sweep()
    assert result.scanned == 0
    assert _reload(conn).status == LedgerStatus.CLAIMED


def test_ownerless_pre_dispatch_row_within_window_is_left_for_resume(conn):
    """Nothing dispatched and still inside its window: leave it re-claimable."""
    _claim(conn, lease_seconds=60, abandon_seconds=86_400)
    clock = _Clock(NOW + timedelta(minutes=5))
    result = Reconciler(conn, clock=clock).sweep()
    assert result.scanned == 1
    assert result.left_for_resume == 1
    assert result.abandoned == 0
    assert result.marked_unknown == 0
    assert _reload(conn).status == LedgerStatus.CLAIMED


def test_stranded_claimed_row_past_deadline_becomes_abandoned_not_unknown(conn):
    """Provably not dispatched, so `abandoned` — which is re-claimable."""
    _claim(conn, lease_seconds=60, abandon_seconds=120)
    clock = _Clock(NOW + timedelta(hours=1))
    result = Reconciler(conn, clock=clock).sweep()
    assert result.abandoned == 1
    assert result.marked_unknown == 0
    row = _reload(conn)
    assert row.status == LedgerStatus.ABANDONED
    assert row.is_reclaimable is True


def test_stranded_execution_claimed_row_becomes_unknown(conn):
    """At or after the claim the lost owner may already have dispatched."""
    row = _claim(conn, lease_seconds=60).row
    row = transition(conn, row, to_status=LedgerStatus.EVALUATED,
                     expected_fencing_token=row.fencing_token, now=NOW)
    transition(conn, row, to_status=LedgerStatus.EXECUTION_CLAIMED,
               expected_fencing_token=row.fencing_token, now=NOW)
    conn.commit()

    result = Reconciler(conn, clock=_Clock(NOW + timedelta(hours=1))).sweep()
    assert result.marked_unknown == 1
    assert result.abandoned == 0
    assert _reload(conn).status == LedgerStatus.UNKNOWN


def test_stranded_executing_row_becomes_unknown(conn):
    row = _claim(conn, lease_seconds=60).row
    for status in (LedgerStatus.EVALUATED, LedgerStatus.EXECUTION_CLAIMED,
                   LedgerStatus.EXECUTING):
        row = transition(conn, row, to_status=status,
                         expected_fencing_token=row.fencing_token, now=NOW)
    conn.commit()

    result = Reconciler(conn, clock=_Clock(NOW + timedelta(hours=1))).sweep()
    assert result.marked_unknown == 1
    assert _reload(conn).status == LedgerStatus.UNKNOWN


def test_crash_before_any_status_write_is_still_detected(conn):
    """Lease expiry is the only signal that survives that crash.

    The row never advanced past `claimed` and never recorded a failure, so a
    status-only scheme would never notice it.
    """
    _claim(conn, lease_seconds=30, abandon_seconds=60)
    # Simulate the crash: the owner vanishes without releasing or transitioning.
    result = Reconciler(conn, clock=_Clock(NOW + timedelta(hours=2))).sweep()
    assert result.scanned == 1
    assert result.abandoned == 1


def test_released_row_with_no_expiry_is_swept(conn):
    row = _claim(conn).row
    release(conn, row, expected_fencing_token=row.fencing_token)
    conn.commit()
    result = Reconciler(conn, clock=_Clock(NOW)).sweep()
    assert result.scanned == 1


def test_reconciler_never_redispatches(conn):
    """No sweep may move a row toward execution.

    Re-running a possibly-completed side effect is the failure mode this whole
    subsystem exists to prevent.
    """
    row = _claim(conn, lease_seconds=60).row
    for status in (LedgerStatus.EVALUATED, LedgerStatus.EXECUTION_CLAIMED):
        row = transition(conn, row, to_status=status,
                         expected_fencing_token=row.fencing_token, now=NOW)
    conn.commit()

    Reconciler(conn, clock=_Clock(NOW + timedelta(hours=1))).sweep()
    after = _reload(conn)
    assert after.status == LedgerStatus.UNKNOWN
    assert after.status != LedgerStatus.EXECUTING


def test_unknown_rows_are_not_swept_again(conn):
    """`unknown` is terminal; it waits for evidence, not another sweep."""
    row = _claim(conn, lease_seconds=60).row
    for status in (LedgerStatus.EVALUATED, LedgerStatus.EXECUTION_CLAIMED,
                   LedgerStatus.EXECUTING, LedgerStatus.UNKNOWN):
        row = transition(conn, row, to_status=status,
                         expected_fencing_token=row.fencing_token, now=NOW)
    conn.commit()
    result = Reconciler(conn, clock=_Clock(NOW + timedelta(days=1))).sweep()
    assert result.scanned == 0


def test_sweep_is_bounded_by_batch_limit(conn):
    for index in range(10):
        _claim(conn, key=f"k{index}", lease_seconds=60)
    result = Reconciler(
        conn, clock=_Clock(NOW + timedelta(hours=1)), batch_limit=4
    ).sweep()
    assert result.scanned == 4


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


def test_sweep_audits_each_disposition(conn):
    _claim(conn, key="abandon-me", lease_seconds=60, abandon_seconds=60)
    row = _claim(conn, key="unknown-me", lease_seconds=60).row
    for status in (LedgerStatus.EVALUATED, LedgerStatus.EXECUTION_CLAIMED):
        row = transition(conn, row, to_status=status,
                         expected_fencing_token=row.fencing_token, now=NOW)
    conn.commit()

    Reconciler(conn, clock=_Clock(NOW + timedelta(hours=1))).sweep()
    events = [
        r[0] for r in conn.execute(
            "SELECT event_type FROM audit_log "
            "WHERE actor_id = 'voscus-reconciler' ORDER BY rowid"
        )
    ]
    assert "operation_ledger_abandoned" in events
    assert "operation_ledger_fenced" in events


def test_audit_events_carry_no_content(conn):
    """Reconciliation metadata is counts and identifiers, never request content.

    Asserted as an exact key set rather than a substring scan: `fencing_token`
    legitimately contains "token", so a substring check would either fail on
    safe data or be loosened until it proved nothing.
    """
    import json  # noqa: PLC0415

    _claim(conn, lease_seconds=60, abandon_seconds=60)
    Reconciler(conn, clock=_Clock(NOW + timedelta(hours=1))).sweep()
    raw = conn.execute(
        "SELECT metadata_json FROM audit_log WHERE actor_id = 'voscus-reconciler'"
    ).fetchone()[0]
    metadata = json.loads(raw)
    assert set(metadata) == {
        "audit_schema_version", "operation", "status",
        "attempt_count", "fencing_token", "swept_at",
    }
    # `operation` is a fixed operation NAME from the runtime, not caller input.
    assert metadata["operation"] == "guarded_files.write"


# ---------------------------------------------------------------------------
# Loop driver and CLI
# ---------------------------------------------------------------------------


def test_run_loop_is_bounded_for_tests(conn):
    clock = _Clock(NOW)
    reconciler = Reconciler(conn, clock=clock)
    results = reconciler.run_loop(
        interval_seconds=0.01, max_iterations=3, sleep=lambda _: None
    )
    assert len(results) == 3
    assert reconciler.last_successful_sweep() is not None


def test_cli_once_returns_zero(tmp_path):
    db = tmp_path / "cli.db"
    setup = connect_db(str(db))
    try:
        initialize_db(setup)
    finally:
        setup.close()
    assert main(["--once", "--db", str(db)]) == 0


def test_cli_health_reports_stale_before_any_sweep(tmp_path, capsys):
    db = tmp_path / "cli-health.db"
    setup = connect_db(str(db))
    try:
        initialize_db(setup)
    finally:
        setup.close()
    assert main(["--health", "--db", str(db)]) == 1
    assert "stale" in capsys.readouterr().out


def test_cli_health_reports_healthy_after_a_sweep(tmp_path, capsys):
    db = tmp_path / "cli-health2.db"
    setup = connect_db(str(db))
    try:
        initialize_db(setup)
    finally:
        setup.close()
    assert main(["--once", "--db", str(db)]) == 0
    capsys.readouterr()
    assert main(["--health", "--db", str(db), "--max-sweep-age", "600"]) == 0
    assert "healthy" in capsys.readouterr().out


def test_cli_requires_a_mode(tmp_path):
    with pytest.raises(SystemExit):
        main(["--db", str(tmp_path / "x.db")])


def test_cli_refuses_an_older_schema(tmp_path):
    db = tmp_path / "old.db"
    conn = connect_db(str(db))
    try:
        conn.execute(
            "CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT)"
        )
        conn.commit()
    finally:
        conn.close()
    assert main(["--once", "--db", str(db), "--wait-for-schema", "0"]) == 2

# ---------------------------------------------------------------------------
# Health must reflect whether reconciliation actually worked (Gate 3 item 3)
# ---------------------------------------------------------------------------


def test_sweep_with_row_errors_does_not_update_last_success_at(conn, monkeypatch):
    """A failing sweep must not stamp success.

    run_once() used to call record_successful_sweep() unconditionally, so a
    reconciler that errored on every single row still refreshed last_success_at
    and kept passing its healthcheck — reporting healthy while recovering
    nothing.
    """
    _claim(conn, lease_seconds=60, abandon_seconds=60)
    clock = _Clock(NOW + timedelta(hours=1))
    reconciler = Reconciler(conn, clock=clock)

    def _explode(*_args, **_kwargs):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(
        "voscus.reconcile.transition", _explode, raising=True
    )
    result = reconciler.run_once()

    assert result.errors, "the row error must be recorded"
    assert result.succeeded is False
    assert reconciler.last_successful_sweep() is None, (
        "a sweep that failed every row must not stamp last_success_at"
    )


def test_health_becomes_unhealthy_after_repeated_failing_sweeps(conn, monkeypatch):
    clock = _Clock(NOW)
    reconciler = Reconciler(conn, clock=clock)
    reconciler.run_once()                      # clean sweep, nothing to do
    assert reconciler.is_healthy(max_age_seconds=60) is True

    _claim(conn, lease_seconds=60, abandon_seconds=60)
    conn.commit()
    clock.advance(hours=1)

    def _explode(*_args, **_kwargs):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr("voscus.reconcile.transition", _explode, raising=True)
    for _ in range(3):
        assert reconciler.run_once().succeeded is False
        clock.advance(minutes=5)

    assert reconciler.is_healthy(max_age_seconds=60) is False, (
        "repeated failing sweeps must age the health signal out"
    )


def test_conflicts_alone_do_not_fail_a_sweep(conn):
    """Losing a CAS means another worker won — the mechanism working."""
    result = SweepResult(scanned=1, conflicts=1)
    assert result.succeeded is True


def test_sweep_result_reports_success_in_its_dict(conn):
    assert SweepResult().as_dict()["succeeded"] is True
    assert SweepResult(errors=["OperationalError"]).as_dict()["succeeded"] is False
