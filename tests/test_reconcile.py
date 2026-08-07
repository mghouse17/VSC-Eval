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
import json
from uuid import uuid4

import pytest

from tests.factories import make_action, make_policy_set
from tests.github_gateway_support import FakeTransport, make_config
from voscus.db.execution_service import ExecutionService
from voscus.db.migration_runner import MigrationError
from voscus.db.operation_ledger import (
    LedgerStatus,
    claim,
    load,
    release,
    transition,
)
from voscus.db.store import connect_db, initialize_db
from voscus.db.service import DatabaseService
from voscus.engine.orchestrator import evaluate_action
from voscus.github_gateway import idempotency as github_ledger
from voscus.github_gateway.auth import GitHubCredential
from voscus.github_gateway.client import GitHubClient
from voscus.github_gateway.recovery import GitHubEvidenceVerifier, GitHubStateEvidence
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


def _seed_github_unknown(  # pylint: disable=too-many-arguments
    conn, *, key="github-unknown", operation="delete_branch", desired_state=None,
    correlation_id=None,
):
    """Create one fully linked UNKNOWN execution + GitHub ledger row."""
    db = DatabaseService(conn)
    executions = ExecutionService(conn)
    action = make_action(id=uuid4(), agent_id="agent-1")
    evaluation = evaluate_action(action=action, policy_set=make_policy_set())
    action_id, decision_id, _ = db.persist_evaluation(
        action, evaluation, request_id=f"seed-{key}"
    )
    execution = executions.create_execution(
        action_id=action_id, decision_id=decision_id,
        executor_type="github_gateway", executor_id="dead-gateway",
        request_id=f"exec-{key}", idempotency_key=key, actor="agent-1",
    )
    executions.authorize_execution(execution.execution_id, actor="agent-1")
    executions.start_execution(execution.execution_id, actor="agent-1")
    executions.mark_execution_unknown(execution.execution_id, actor="agent-1")

    identity = github_ledger.LedgerIdentity("agent-1", "__default__", key)
    claimed = github_ledger.claim(
        conn, identity=identity, request_fingerprint=f"fp-{key}",
        operation=operation, repository="octocat/hello-world",
        lease_owner="dead-gateway", lease_seconds=-1,
    )
    fields = {}
    if correlation_id is not None:
        fields["external_correlation_id"] = correlation_id
    github_ledger.update(
        conn, identity, expected_fencing_token=claimed.row.fencing_token,
        status="unknown", action_id=action_id, decision_id=decision_id,
        execution_id=execution.execution_id,
        external_state_evidence_json=json.dumps(
            desired_state or {"branch": "feature", "expected_sha": "abc"},
            sort_keys=True, separators=(",", ":"),
        ),
        **fields,
    )
    row = github_ledger.load(conn, identity)
    assert row is not None
    return row


# Automatic resolution now requires attribution, and only a server-owned
# correlation supplies it. Workflow dispatch is the cheapest correlated operation
# to seed, so it stands in for "an operation the sweep may actually resolve".
WORKFLOW_CORRELATION = "vc_" + "7c" * 32


def _seed_correlated_unknown(conn, *, key="github-unknown"):
    """A linked UNKNOWN row the sweep is permitted to resolve."""
    return _seed_github_unknown(
        conn, key=key, operation="trigger_workflow",
        desired_state={
            "workflow_id": "ci.yml", "ref": "main", "input_names": [],
            "workflow_correlation_id": WORKFLOW_CORRELATION,
        },
        correlation_id=f"workflow-correlation:{WORKFLOW_CORRELATION}",
    )


def _correlated_run_transport(correlation=WORKFLOW_CORRELATION):
    """One dispatch run carrying the token the server minted for this operation."""
    return FakeTransport().route(
        "GET", "/actions/workflows/ci.yml/runs", 200,
        {"workflow_runs": [{
            "id": 5001, "event": "workflow_dispatch", "head_branch": "main",
            "path": ".github/workflows/ci.yml",
            "display_title": f"voscus:{correlation}", "workflow_id": 42,
        }]},
    )


def _github_verifier(transport):
    config = make_config()
    return GitHubEvidenceVerifier(
        GitHubClient(GitHubCredential.for_test(), transport, config), config,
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
    """General UNKNOWN rows without a verifier remain operator-owned."""
    row = _claim(conn, lease_seconds=60).row
    for status in (LedgerStatus.EVALUATED, LedgerStatus.EXECUTION_CLAIMED,
                   LedgerStatus.EXECUTING, LedgerStatus.UNKNOWN):
        row = transition(conn, row, to_status=status,
                         expected_fencing_token=row.fencing_token, now=NOW)
    conn.commit()
    result = Reconciler(conn, clock=_Clock(NOW + timedelta(days=1))).sweep()
    assert result.scanned == 0


# ---------------------------------------------------------------------------
# Automatic provider-evidence reconciliation
# ---------------------------------------------------------------------------


def test_github_unknown_is_automatically_resolved_by_read_only_evidence(conn):
    row = _seed_correlated_unknown(conn)
    transport = _correlated_run_transport()
    result = Reconciler(
        conn, clock=_Clock(NOW), evidence_verifier=_github_verifier(transport),
    ).run_once()

    assert result.evidence_scanned == 1
    assert result.evidence_resolved == 1
    assert result.evidence_inconclusive == 0
    assert github_ledger.load(conn, row.identity).status == "succeeded"
    assert conn.execute(
        "SELECT status FROM executions WHERE execution_id = ?", (row.execution_id,)
    ).fetchone()[0] == "succeeded"
    assert transport.calls and {method for method, _ in transport.calls} == {"GET"}
    audit = conn.execute(
        "SELECT actor_type, actor_id, metadata_json FROM audit_log "
        "WHERE event_type = 'operation_ledger_responded' ORDER BY rowid DESC LIMIT 1"
    ).fetchone()
    assert tuple(audit[:2]) == ("system", "voscus-reconciler")
    assert json.loads(audit[2])["reconciliation_mode"] == "automatic"


def test_a_branch_still_at_its_pre_dispatch_sha_is_not_resolved_as_failed(conn):
    """A deletion that appears not to have happened is still not proven.

    The branch sitting at exactly the SHA we observed before dispatch is only
    the current net state: the DELETE could have succeeded and a third party
    recreated the branch there. Under the same adversarial model applied
    everywhere else, "nothing happened" is an observation, not a conclusion, so
    the sweep records it and leaves the row for a named operator.
    """
    row = _seed_github_unknown(conn)
    transport = FakeTransport().route(
        "GET", "/branches/feature", 200, {"commit": {"sha": "abc"}},
    )
    result = Reconciler(
        conn, clock=_Clock(NOW), evidence_verifier=_github_verifier(transport),
    ).run_once()

    assert result.evidence_scanned == 1
    assert result.evidence_resolved == 0
    assert result.evidence_inconclusive == 1
    assert github_ledger.load(conn, row.identity).status == "unknown"
    assert conn.execute(
        "SELECT status FROM executions WHERE execution_id = ?", (row.execution_id,)
    ).fetchone()[0] == "unknown"
    assert {method for method, _ in transport.calls} == {"GET"}
    attempt = conn.execute(
        "SELECT metadata_json FROM audit_log "
        "WHERE event_type = 'execution_reconciliation_attempted' "
        "ORDER BY rowid DESC LIMIT 1"
    ).fetchone()
    recorded = json.loads(attempt[0])["reconciliation_evidence"]
    assert recorded["verification"] == "insufficient_attribution", recorded
    assert recorded["attribution"] == "effect_absent", recorded


def test_an_uncorrelated_run_never_resolves_a_dispatch(conn):
    """The confounder for the correlated class: same workflow, other token."""
    row = _seed_correlated_unknown(conn)
    transport = _correlated_run_transport(correlation="vc_" + "1d" * 32)
    result = Reconciler(
        conn, clock=_Clock(NOW), evidence_verifier=_github_verifier(transport),
    ).run_once()

    assert result.evidence_resolved == 0
    assert github_ledger.load(conn, row.identity).status == "unknown"


def test_inconclusive_evidence_stays_unknown_and_observes_retry_backoff(conn):
    row = _seed_github_unknown(conn)
    transport = FakeTransport().route(
        "GET", "/branches/feature", 200, {"commit": {"sha": "different"}},
    )
    clock = _Clock(NOW)
    reconciler = Reconciler(
        conn, clock=clock, evidence_verifier=_github_verifier(transport),
        evidence_retry_interval_seconds=300,
    )

    first = reconciler.run_once()
    assert first.evidence_scanned == 1
    assert first.evidence_inconclusive == 1
    assert github_ledger.load(conn, row.identity).status == "unknown"
    assert conn.execute(
        "SELECT status, last_reconciliation_attempt_at FROM executions "
        "WHERE execution_id = ?", (row.execution_id,)
    ).fetchone()[1] is not None

    clock.advance(seconds=30)
    second = reconciler.run_once()
    assert second.evidence_scanned == 0
    assert len(transport.calls) == 1


def test_provider_error_stamps_attempt_and_fails_sweep_health(conn):
    row = _seed_github_unknown(conn)
    transport = FakeTransport().route(
        "GET", "/branches/feature", 503, {"message": "unavailable"},
    )
    clock = _Clock(NOW)
    reconciler = Reconciler(
        conn, clock=clock, evidence_verifier=_github_verifier(transport),
    )

    result = reconciler.run_once()
    assert result.succeeded is False
    assert result.errors == ["EvidenceInspectionError"]
    assert reconciler.last_successful_sweep() is None
    assert github_ledger.load(conn, row.identity).status == "unknown"
    assert conn.execute(
        "SELECT last_reconciliation_attempt_at FROM executions WHERE execution_id = ?",
        (row.execution_id,),
    ).fetchone()[0] is not None

    # Clean loop iterations inside the retry window must not overwrite the
    # outage with a successful heartbeat merely because no GET is due yet.
    clock.advance(seconds=30)
    backed_off = reconciler.run_once()
    assert backed_off.errors == ["EvidenceRetryBackoff"]
    assert reconciler.last_successful_sweep() is None
    assert len(transport.calls) == 1

    clock.advance(seconds=270)
    transport.route(
        "GET", "/branches/feature", 200, {"commit": {"sha": "different"}},
    )
    recovered = reconciler.run_once()
    assert recovered.succeeded is True
    assert recovered.evidence_inconclusive == 1
    assert reconciler.last_successful_sweep() == clock.now


def test_malformed_trusted_observation_is_not_persisted_or_resolved(conn):
    row = _seed_github_unknown(conn)

    class MalformedVerifier:
        verifier_id = "test-verifier"

        @staticmethod
        def inspect(_context):
            return GitHubStateEvidence(
                outcome="succeeded", reference="x" * 501,
                digest="a" * 64, observed_at=NOW.isoformat(), state={},
            )

    result = Reconciler(
        conn, clock=_Clock(NOW), evidence_verifier=MalformedVerifier(),
    ).run_once()
    assert result.errors == ["EvidenceInspectionError"]
    assert github_ledger.load(conn, row.identity).status == "unknown"
    assert conn.execute(
        "SELECT status FROM executions WHERE execution_id = ?", (row.execution_id,)
    ).fetchone()[0] == "unknown"
    persisted = " ".join(
        str(value) for record in conn.execute("SELECT * FROM audit_log")
        for value in tuple(record) if value is not None
    )
    assert "x" * 501 not in persisted


def test_automatic_resolution_is_atomic_when_gateway_finalization_conflicts(
    conn, monkeypatch,
):
    row = _seed_correlated_unknown(conn)
    original_update = github_ledger.update

    def fail_terminal(connection, identity, *, expected_fencing_token, **fields):
        if fields.get("status") == "succeeded":
            raise RuntimeError("injected stale owner")
        return original_update(
            connection, identity,
            expected_fencing_token=expected_fencing_token, **fields,
        )

    monkeypatch.setattr(github_ledger, "update", fail_terminal)
    result = Reconciler(
        conn, clock=_Clock(NOW),
        evidence_verifier=_github_verifier(_correlated_run_transport()),
    ).run_once()

    assert result.conflicts == 1
    assert result.evidence_resolved == 0
    assert github_ledger.load(conn, row.identity).status == "unknown"
    assert conn.execute(
        "SELECT status FROM executions WHERE execution_id = ?", (row.execution_id,)
    ).fetchone()[0] == "unknown"


def test_unlinked_github_unknown_is_not_eligible_for_automatic_recovery(conn):
    identity = github_ledger.LedgerIdentity("agent-1", "__default__", "unlinked")
    claimed = github_ledger.claim(
        conn, identity=identity, request_fingerprint="fp", operation="delete_branch",
        repository="octocat/hello-world", lease_owner="dead", lease_seconds=-1,
    )
    github_ledger.update(
        conn, identity, expected_fencing_token=claimed.row.fencing_token,
        status="unknown", external_state_evidence_json=json.dumps(
            {"branch": "feature", "expected_sha": "abc"}
        ),
    )
    transport = FakeTransport()
    result = Reconciler(
        conn, clock=_Clock(NOW), evidence_verifier=_github_verifier(transport),
    ).run_once()
    assert result.evidence_scanned == 0
    assert not transport.calls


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
