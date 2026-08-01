"""Operation ledger: claim, state machine, leases, fencing, resume, replay.

Covers the audit's duplicate-execution findings (P1-04/P1-05) and the follow-up
requirements: a complete transition matrix, deterministic-vs-transient failure
dispositions, fencing that cannot let two owners dispatch, and a restart edge
that cannot race.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from voscus.db.operation_ledger import (
    ACTIVE_STATUSES,
    ALLOWED_TRANSITIONS,
    DEFAULT_PROJECT_SCOPE,
    PRE_DISPATCH_STATUSES,
    RECLAIMABLE_STATUSES,
    REPLAYABLE_STATUSES,
    TERMINAL_STATUSES,
    LedgerConflictError,
    LedgerError,
    LedgerStaleOwnerError,
    LedgerStatus,
    LedgerTransitionError,
    ReservedScopeError,
    claim,
    fence,
    heartbeat,
    load,
    normalize_project_scope,
    release,
    restart_abandoned,
    safe_outcome_envelope,
    sweep_expired_leases,
    transition,
)
from voscus.db.store import connect_db, initialize_db

NOW = datetime(2026, 7, 31, 12, 0, 0, tzinfo=timezone.utc)


@pytest.fixture(name="conn")
def _conn(tmp_path):
    connection = connect_db(str(tmp_path / "ledger.db"))
    initialize_db(connection)
    yield connection
    connection.close()


def _claim(conn, *, key="idem-1", fingerprint="fp-1", owner="worker-a",
           project=None, now=NOW, **kwargs):
    return claim(
        conn,
        principal_id="agent-1",
        project_id=project,
        operation="guarded_files.write",
        idempotency_key=key,
        request_fingerprint=fingerprint,
        actor_id="agent-1",
        lease_owner=owner,
        now=now,
        **kwargs,
    )


def _advance(row, conn, *statuses, now=NOW):
    """Walk a row through a sequence of states, respecting the matrix."""
    for status in statuses:
        row = transition(
            conn, row, to_status=status,
            expected_fencing_token=row.fencing_token, now=now,
        )
    return row


# ---------------------------------------------------------------------------
# Claim is the authority
# ---------------------------------------------------------------------------


def test_first_claim_owns_the_operation(conn):
    result = _claim(conn)
    assert result.owned is True
    assert result.replayed is False
    assert result.row.status == LedgerStatus.CLAIMED
    assert result.row.fencing_token == 1
    assert result.row.attempt_count == 1


def test_second_claim_under_live_lease_does_not_own(conn):
    _claim(conn)
    again = _claim(conn, owner="worker-b")
    assert again.owned is False
    assert again.replayed is False
    assert again.resumed is False


def test_same_key_different_fingerprint_conflicts(conn):
    _claim(conn)
    with pytest.raises(LedgerConflictError):
        _claim(conn, fingerprint="fp-DIFFERENT")


def test_absent_project_normalizes_to_the_default_scope(conn):
    result = _claim(conn, project=None)
    assert result.row.project_id == DEFAULT_PROJECT_SCOPE


def test_concurrent_duplicate_without_project_is_deduplicated(conn):
    """A NULL key column would let two 'identical' rows coexist.

    Every key column is NOT NULL and an absent project is normalized, so the
    second claim collides on the primary key exactly as it should.
    """
    first = _claim(conn, project=None)
    second = _claim(conn, project=None, owner="worker-b")
    assert first.owned is True
    assert second.owned is False
    count = conn.execute("SELECT COUNT(*) FROM operation_ledger").fetchone()[0]
    assert count == 1


def test_same_key_different_project_is_distinct_operation(conn):
    first = _claim(conn, project="project-a")
    second = _claim(conn, project="project-b")
    assert first.owned is True
    assert second.owned is True
    count = conn.execute("SELECT COUNT(*) FROM operation_ledger").fetchone()[0]
    assert count == 2


# ---------------------------------------------------------------------------
# Reserved namespaces
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    ["__default__", "__legacy__", "__anything__",
     "legacy:unattributed", "shared:legacy-admin", "system:x", "internal:y"],
)
def test_reserved_project_scope_rejected_from_user_input(value):
    with pytest.raises(ReservedScopeError):
        normalize_project_scope(value)


def test_reserved_principal_rejected_at_claim(conn):
    with pytest.raises(ReservedScopeError):
        claim(
            conn, principal_id="legacy:unattributed", project_id="p",
            operation="op", idempotency_key="k", request_fingerprint="f",
            actor_id="a", lease_owner="w", now=NOW,
        )


def test_ordinary_identifiers_are_accepted():
    assert normalize_project_scope("proj-1") == "proj-1"
    assert normalize_project_scope("legacy-system") == "legacy-system"


# ---------------------------------------------------------------------------
# Transition matrix
# ---------------------------------------------------------------------------


def test_status_sets_partition_correctly():
    assert ACTIVE_STATUSES & TERMINAL_STATUSES == frozenset()
    assert REPLAYABLE_STATUSES <= TERMINAL_STATUSES
    assert RECLAIMABLE_STATUSES <= TERMINAL_STATUSES
    assert PRE_DISPATCH_STATUSES <= ACTIVE_STATUSES
    # unknown is terminal but neither replayable nor reclaimable: dispatch is
    # ambiguous, so it must block until reconciliation resolves it.
    assert LedgerStatus.UNKNOWN not in REPLAYABLE_STATUSES
    assert LedgerStatus.UNKNOWN not in RECLAIMABLE_STATUSES


def test_every_status_has_a_transition_entry():
    known = ACTIVE_STATUSES | TERMINAL_STATUSES
    assert set(ALLOWED_TRANSITIONS) == known


def test_execution_claimed_and_later_are_not_pre_dispatch():
    assert LedgerStatus.EXECUTION_CLAIMED not in PRE_DISPATCH_STATUSES
    assert LedgerStatus.EXECUTING not in PRE_DISPATCH_STATUSES


def test_allow_and_warn_reach_execution_claimed(conn):
    row = _claim(conn).row
    row = transition(
        conn, row, to_status=LedgerStatus.EVALUATED,
        expected_fencing_token=row.fencing_token, policy_outcome="ALLOW", now=NOW,
    )
    row = transition(
        conn, row, to_status=LedgerStatus.EXECUTION_CLAIMED,
        expected_fencing_token=row.fencing_token, now=NOW,
    )
    assert row.status == LedgerStatus.EXECUTION_CLAIMED
    assert row.policy_outcome == "ALLOW"


def test_blocked_decision_is_a_successful_request_with_block_outcome(conn):
    """A returned BLOCK is a completed request, not a failure."""
    row = _claim(conn).row
    row = transition(
        conn, row, to_status=LedgerStatus.EVALUATED,
        expected_fencing_token=row.fencing_token, policy_outcome="BLOCK", now=NOW,
    )
    row = transition(
        conn, row, to_status=LedgerStatus.RESPONDED,
        expected_fencing_token=row.fencing_token, now=NOW,
    )
    assert row.status == LedgerStatus.RESPONDED
    assert row.policy_outcome == "BLOCK"
    assert row.is_replayable is True


def test_decision_only_request_terminates_at_responded(conn):
    row = _claim(conn).row
    row = _advance(row, conn, LedgerStatus.EVALUATED, LedgerStatus.RESPONDED)
    assert row.status == LedgerStatus.RESPONDED
    assert row.is_terminal


@pytest.mark.parametrize(
    "outcome", ["rejected", "cancelled", "expired"],
)
def test_approval_denial_terminates_at_responded_not_failed(conn, outcome):
    row = _claim(conn).row
    row = _advance(row, conn, LedgerStatus.EVALUATED, LedgerStatus.AWAITING_APPROVAL)
    row = transition(
        conn, row, to_status=LedgerStatus.RESPONDED,
        expected_fencing_token=row.fencing_token,
        approval_outcome=outcome, now=NOW,
    )
    assert row.status == LedgerStatus.RESPONDED
    assert row.approval_outcome == outcome


def test_pre_dispatch_failures_terminate_at_request_failed(conn):
    row = _claim(conn).row
    row = transition(
        conn, row, to_status=LedgerStatus.REQUEST_FAILED,
        expected_fencing_token=row.fencing_token,
        outcome_envelope=safe_outcome_envelope(
            kind="error", error_code="payload_contains_credential_material",
            error_class="PayloadUnsafeError", status_code=400,
        ),
        now=NOW,
    )
    assert row.status == LedgerStatus.REQUEST_FAILED
    assert row.is_replayable is True


def test_invalid_transition_rejected(conn):
    row = _claim(conn).row
    with pytest.raises(LedgerTransitionError):
        transition(
            conn, row, to_status=LedgerStatus.SUCCEEDED,
            expected_fencing_token=row.fencing_token, now=NOW,
        )


def test_terminal_states_are_protected(conn):
    row = _claim(conn).row
    row = _advance(row, conn, LedgerStatus.EVALUATED, LedgerStatus.RESPONDED)
    with pytest.raises(LedgerTransitionError):
        transition(
            conn, row, to_status=LedgerStatus.EXECUTING,
            expected_fencing_token=row.fencing_token, now=NOW,
        )


def test_unknown_resolves_only_to_succeeded_or_failed(conn):
    assert ALLOWED_TRANSITIONS[LedgerStatus.UNKNOWN] == frozenset(
        {LedgerStatus.SUCCEEDED, LedgerStatus.FAILED}
    )


def test_reconciliation_resolves_unknown_and_stamps_reconciled_at(conn):
    row = _claim(conn).row
    row = _advance(
        row, conn, LedgerStatus.EVALUATED, LedgerStatus.EXECUTION_CLAIMED,
        LedgerStatus.EXECUTING, LedgerStatus.UNKNOWN,
    )
    resolved = transition(
        conn, row, to_status=LedgerStatus.SUCCEEDED,
        expected_fencing_token=row.fencing_token,
        external_state_evidence={"pr_number": 7, "head_sha": "abc123"},
        now=NOW + timedelta(minutes=5),
    )
    assert resolved.status == LedgerStatus.SUCCEEDED
    assert resolved.reconciled_at is not None
    assert resolved.external_state_evidence == {"pr_number": 7, "head_sha": "abc123"}


# ---------------------------------------------------------------------------
# Boundary D: transient failures must not poison the key
# ---------------------------------------------------------------------------


def test_transient_failure_releases_ownership_and_key_is_reusable(conn):
    """A database hiccup must not terminalize the operation."""
    row = _claim(conn).row
    row = transition(
        conn, row, to_status=LedgerStatus.EVALUATED,
        expected_fencing_token=row.fencing_token, policy_outcome="ALLOW", now=NOW,
    )
    released = release(conn, row, expected_fencing_token=row.fencing_token)
    # Status is untouched: only ownership was given up.
    assert released.status == LedgerStatus.EVALUATED
    assert released.lease_owner is None
    assert released.is_terminal is False

    resumed = _claim(conn, owner="worker-b", now=NOW + timedelta(seconds=1))
    assert resumed.owned is True
    assert resumed.resumed is True
    assert resumed.row.status == LedgerStatus.EVALUATED
    assert resumed.row.fencing_token == 2


def test_transient_failure_never_writes_request_failed(conn):
    row = _claim(conn).row
    release(conn, row, expected_fencing_token=row.fencing_token)
    current = load(
        conn, principal_id="agent-1", project_id=None,
        operation="guarded_files.write", idempotency_key="idem-1",
    )
    assert current.status != LedgerStatus.REQUEST_FAILED
    assert current.status == LedgerStatus.CLAIMED


def test_release_with_stale_token_rejected(conn):
    row = _claim(conn).row
    release(conn, row, expected_fencing_token=row.fencing_token)
    fenced = fence(conn, _reload(conn), lease_owner="worker-b",
                   now=NOW + timedelta(seconds=1))
    assert fenced.fencing_token == 2
    with pytest.raises(LedgerStaleOwnerError):
        release(conn, row, expected_fencing_token=1)


def _reload(conn):
    return load(
        conn, principal_id="agent-1", project_id=None,
        operation="guarded_files.write", idempotency_key="idem-1",
    )


# ---------------------------------------------------------------------------
# Leases and fencing
# ---------------------------------------------------------------------------


def test_lease_expiry_alone_is_not_a_business_outcome(conn):
    row = _claim(conn, lease_seconds=60).row
    later = NOW + timedelta(minutes=5)
    assert row.lease_is_live(NOW) is True
    assert row.lease_is_live(later) is False
    # The row is still exactly where it was; nothing about the operation failed.
    assert _reload(conn).status == LedgerStatus.CLAIMED


def test_expired_lease_before_execution_claim_resumes(conn):
    _claim(conn, lease_seconds=60)
    later = NOW + timedelta(minutes=5)
    resumed = _claim(conn, owner="worker-b", now=later)
    assert resumed.owned is True
    assert resumed.resumed is True
    assert resumed.row.fencing_token == 2
    assert resumed.row.lease_owner == "worker-b"


def test_expired_lease_at_execution_claimed_becomes_unknown(conn):
    """After the claim the old owner may already have dispatched (Boundary C)."""
    row = _claim(conn, lease_seconds=60).row
    row = _advance(row, conn, LedgerStatus.EVALUATED, LedgerStatus.EXECUTION_CLAIMED)
    later = NOW + timedelta(minutes=5)
    result = _claim(conn, owner="worker-b", now=later)
    assert result.owned is False
    assert result.row.status == LedgerStatus.UNKNOWN


def test_expired_lease_while_executing_becomes_unknown(conn):
    row = _claim(conn, lease_seconds=60).row
    row = _advance(
        row, conn, LedgerStatus.EVALUATED, LedgerStatus.EXECUTION_CLAIMED,
        LedgerStatus.EXECUTING,
    )
    result = _claim(conn, owner="worker-b", now=NOW + timedelta(minutes=5))
    assert result.owned is False
    assert result.row.status == LedgerStatus.UNKNOWN


def test_replacement_owner_never_dispatches_after_execution_claimed(conn):
    """fence() refuses at or after the claim; there is no automatic takeover."""
    row = _claim(conn, lease_seconds=60).row
    row = _advance(row, conn, LedgerStatus.EVALUATED, LedgerStatus.EXECUTION_CLAIMED)
    with pytest.raises(LedgerTransitionError, match="execution claim"):
        fence(conn, row, lease_owner="worker-b", now=NOW + timedelta(minutes=5))


def test_stale_owner_terminal_write_rejected_by_fencing_cas(conn):
    """The old owner may still dispatch; its bookkeeping write must not land."""
    stale = _claim(conn, lease_seconds=60).row
    stale = transition(
        conn, stale, to_status=LedgerStatus.EVALUATED,
        expected_fencing_token=stale.fencing_token, now=NOW,
    )
    # A replacement fences it while the old owner is still working.
    fence(conn, stale, lease_owner="worker-b", now=NOW + timedelta(minutes=5))
    with pytest.raises(LedgerStaleOwnerError):
        transition(
            conn, stale, to_status=LedgerStatus.EXECUTION_CLAIMED,
            expected_fencing_token=stale.fencing_token, now=NOW,
        )


def test_only_one_of_two_racing_replacements_wins_the_fence(conn):
    row = _claim(conn, lease_seconds=60).row
    later = NOW + timedelta(minutes=5)
    fence(conn, row, lease_owner="worker-b", now=later)
    with pytest.raises(LedgerStaleOwnerError, match="another owner won"):
        fence(conn, row, lease_owner="worker-c", now=later)


def test_heartbeat_extends_a_live_lease(conn):
    row = _claim(conn, lease_seconds=60).row
    beat = heartbeat(
        conn, row, expected_fencing_token=row.fencing_token,
        lease_seconds=600, now=NOW + timedelta(seconds=30),
    )
    assert beat.lease_is_live(NOW + timedelta(minutes=5)) is True


def test_heartbeat_rejected_after_fencing(conn):
    row = _claim(conn, lease_seconds=60).row
    fence(conn, row, lease_owner="worker-b", now=NOW + timedelta(minutes=5))
    with pytest.raises(LedgerStaleOwnerError):
        heartbeat(conn, row, expected_fencing_token=row.fencing_token, now=NOW)


def test_terminal_transition_clears_the_lease(conn):
    row = _claim(conn).row
    row = _advance(row, conn, LedgerStatus.EVALUATED, LedgerStatus.RESPONDED)
    assert row.lease_owner is None
    assert row.lease_expires_at is None
    assert row.lease_is_live(NOW) is False


# ---------------------------------------------------------------------------
# unknown blocks; abandoned restarts
# ---------------------------------------------------------------------------


def test_unknown_blocks_reclaim_until_reconciled(conn):
    row = _claim(conn).row
    row = _advance(
        row, conn, LedgerStatus.EVALUATED, LedgerStatus.EXECUTION_CLAIMED,
        LedgerStatus.EXECUTING, LedgerStatus.UNKNOWN,
    )
    blocked = _claim(conn, owner="worker-b", now=NOW + timedelta(hours=1))
    assert blocked.owned is False
    assert blocked.resumed is False
    assert blocked.row.status == LedgerStatus.UNKNOWN


def test_undispatched_operation_ages_to_abandoned_not_unknown(conn):
    """Nothing was dispatched, so the honest terminal is abandoned."""
    row = _claim(conn).row
    row = transition(
        conn, row, to_status=LedgerStatus.ABANDONED,
        expected_fencing_token=row.fencing_token, now=NOW,
    )
    assert row.status == LedgerStatus.ABANDONED
    assert row.is_reclaimable is True


def test_abandoned_key_is_reclaimable_with_incremented_attempt(conn):
    row = _claim(conn).row
    row = transition(
        conn, row, to_status=LedgerStatus.ABANDONED,
        expected_fencing_token=row.fencing_token, now=NOW,
    )
    restarted = _claim(conn, owner="worker-b", now=NOW + timedelta(hours=1))
    assert restarted.owned is True
    assert restarted.resumed is True
    assert restarted.row.status == LedgerStatus.CLAIMED
    assert restarted.row.attempt_count == 2
    assert restarted.row.fencing_token == 2


def test_restart_clears_prior_attempt_state_and_bumps_fencing_token(conn):
    row = _claim(conn).row
    row = transition(
        conn, row, to_status=LedgerStatus.EVALUATED,
        expected_fencing_token=row.fencing_token, policy_outcome="ESCALATE",
        now=NOW,
    )
    row = transition(
        conn, row, to_status=LedgerStatus.ABANDONED,
        expected_fencing_token=row.fencing_token, now=NOW,
    )
    restarted = restart_abandoned(
        conn, row, lease_owner="worker-b", now=NOW + timedelta(hours=1)
    )
    assert restarted.policy_outcome is None
    assert restarted.approval_outcome is None
    assert restarted.action_id is None
    assert restarted.decision_id is None
    assert restarted.approval_id is None
    assert restarted.execution_id is None
    assert restarted.outcome_envelope_json is None
    assert restarted.external_correlation_id is None
    assert restarted.fencing_token == row.fencing_token + 1


def test_concurrent_restart_of_abandoned_key_has_one_winner(conn):
    row = _claim(conn).row
    row = transition(
        conn, row, to_status=LedgerStatus.ABANDONED,
        expected_fencing_token=row.fencing_token, now=NOW,
    )
    restart_abandoned(conn, row, lease_owner="worker-b", now=NOW)
    with pytest.raises(LedgerStaleOwnerError):
        restart_abandoned(conn, row, lease_owner="worker-c", now=NOW)


def test_restart_requires_same_fingerprint(conn):
    row = _claim(conn).row
    row = transition(
        conn, row, to_status=LedgerStatus.ABANDONED,
        expected_fencing_token=row.fencing_token, now=NOW,
    )
    different = row.__class__(**{**row.__dict__, "request_fingerprint": "fp-OTHER"})
    with pytest.raises(LedgerStaleOwnerError):
        restart_abandoned(conn, different, lease_owner="worker-b", now=NOW)


def test_restart_only_from_abandoned(conn):
    row = _claim(conn).row
    with pytest.raises(LedgerTransitionError, match="abandoned"):
        restart_abandoned(conn, row, lease_owner="worker-b", now=NOW)


# ---------------------------------------------------------------------------
# Replay
# ---------------------------------------------------------------------------


def test_terminal_success_replays_the_stored_envelope(conn):
    row = _claim(conn).row
    row = _advance(
        row, conn, LedgerStatus.EVALUATED, LedgerStatus.EXECUTION_CLAIMED,
        LedgerStatus.EXECUTING,
    )
    envelope = safe_outcome_envelope(
        kind="result", status_code=200, result={"path": "README.md"},
    )
    transition(
        conn, row, to_status=LedgerStatus.SUCCEEDED,
        expected_fencing_token=row.fencing_token, outcome_envelope=envelope,
        now=NOW,
    )
    replay = _claim(conn, owner="worker-b", now=NOW + timedelta(seconds=1))
    assert replay.owned is False
    assert replay.replayed is True
    assert replay.row.outcome_envelope == envelope


def test_ledger_replays_typed_exception_and_non_2xx_outcomes(conn):
    """Replay must cover errors too, or a retry re-runs the work behind a 4xx."""
    row = _claim(conn).row
    envelope = safe_outcome_envelope(
        kind="error", status_code=409, error_code="conflict",
        error_class="VoscusConflictError",
    )
    transition(
        conn, row, to_status=LedgerStatus.REQUEST_FAILED,
        expected_fencing_token=row.fencing_token, outcome_envelope=envelope,
        now=NOW,
    )
    replay = _claim(conn, owner="worker-b", now=NOW + timedelta(seconds=1))
    assert replay.replayed is True
    assert replay.row.outcome_envelope["status_code"] == 409
    assert replay.row.outcome_envelope["error_class"] == "VoscusConflictError"


def test_replay_envelope_fields_restricted_to_allowlist():
    with pytest.raises(LedgerError, match="may not carry"):
        safe_outcome_envelope(kind="result", raw_file_bytes=b"secret")


def test_exception_message_never_persisted_only_class_and_code():
    """A message routinely carries paths and payload fragments; the row is durable."""
    with pytest.raises(LedgerError, match="may not carry"):
        safe_outcome_envelope(
            kind="error", error_class="ValueError",
            error_message="token=ghp_REDACTED_EXAMPLE failed",
        )


def test_no_raw_content_in_operation_ledger_columns(conn):
    """The schema itself must offer nowhere to put mutation content."""
    columns = {
        row[1] for row in conn.execute("PRAGMA table_info(operation_ledger)")
    }
    forbidden = {
        "content", "content_bytes", "body", "payload", "payload_json",
        "environment", "env_json", "stdin", "file_content", "diff", "patch",
        "token", "secret", "authorization",
    }
    assert not (columns & forbidden), sorted(columns & forbidden)
    # What IS there is a digest.
    assert "request_digest" in columns


# ---------------------------------------------------------------------------
# Sweeping
# ---------------------------------------------------------------------------


def test_sweep_returns_only_ownerless_active_rows(conn):
    live = _claim(conn, key="live", lease_seconds=3600).row
    stale = _claim(conn, key="stale", lease_seconds=60).row
    done = _claim(conn, key="done").row
    _advance(done, conn, LedgerStatus.EVALUATED, LedgerStatus.RESPONDED)

    swept = sweep_expired_leases(conn, now=NOW + timedelta(minutes=5))
    keys = {row.idempotency_key for row in swept}
    assert keys == {"stale"}
    assert live.idempotency_key not in keys


def test_sweep_treats_missing_expiry_as_ownerless(conn):
    """An owner that never set an expiry cannot be presumed alive."""
    row = _claim(conn).row
    release(conn, row, expected_fencing_token=row.fencing_token)
    swept = sweep_expired_leases(conn, now=NOW)
    assert [r.idempotency_key for r in swept] == ["idem-1"]


def test_every_row_is_terminal_or_leased_or_has_deadline(conn):
    """Invariant sweep: nothing may sit active, ownerless and undated."""
    for index in range(4):
        _claim(conn, key=f"k{index}")
    rows = conn.execute(
        "SELECT status, lease_expires_at, abandon_deadline FROM operation_ledger"
    ).fetchall()
    assert rows
    for status, lease_expires_at, abandon_deadline in rows:
        if status in TERMINAL_STATUSES:
            continue
        assert lease_expires_at is not None or abandon_deadline is not None


# ---------------------------------------------------------------------------
# Schema guarantees
# ---------------------------------------------------------------------------


def test_key_columns_are_not_null(conn):
    info = {
        row[1]: row[3] for row in conn.execute("PRAGMA table_info(operation_ledger)")
    }
    for column in ("principal_id", "project_id", "operation", "idempotency_key"):
        assert info[column] == 1, f"{column} must be NOT NULL"


def test_status_check_constraint_rejects_unknown_status(conn):
    _claim(conn)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE operation_ledger SET status = 'not_a_status'")


def test_updated_at_advances_on_transition(conn):
    row = _claim(conn).row
    before = conn.execute("SELECT updated_at FROM operation_ledger").fetchone()[0]
    transition(
        conn, row, to_status=LedgerStatus.EVALUATED,
        expected_fencing_token=row.fencing_token, now=NOW,
    )
    after = conn.execute("SELECT updated_at FROM operation_ledger").fetchone()[0]
    assert after >= before
