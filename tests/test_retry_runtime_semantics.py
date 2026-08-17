"""What a real busy retry does, and what it must never do (Gate 2.6).

The static verifier proves the retry graph cannot reach an external effect. These
prove the loop's runtime contract: a contended attempt is retried, a *committed*
attempt never is, and an exhausted budget commits nothing.

Contention is induced with a real second connection holding a real write lock,
and the operation under test is the real public one — ``_approval_claim_attempt``
is never replaced, because a test-created attempt would be testing itself.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path

import pytest

from tests.agent_runtime_support import (
    ACTOR,
    CONTEXT,
    fs_connector,
    make_runtime,
    new_conn,
)
from tests.approval_flow_support import approve
from voscus.agent_runtime.errors import ApprovalPendingError
from voscus.db.txn import owned_transaction
from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation
from voscus.retry_safe import claim_execution_with_approval
from voscus.retry_safe import _loop
from voscus.retry_safe.errors import RetryScopeError, SqliteBusyError
from voscus.retry_safe.models import (
    ApprovalClaimRequest,
    ExecutionClaimRequest,
    RetryPolicy,
)

IMMEDIATE = RetryPolicy(max_retries=5, base_delay_ms=0)


def _delete(path: Path) -> FilesystemActionRequest:
    return FilesystemActionRequest(operation=FilesystemOperation.DELETE, path=path.name)


def _seed_approved_claim(tmp_path: Path) -> tuple[sqlite3.Connection, ApprovalClaimRequest]:
    """Drive a real ESCALATE, approve it, and build the claim it authorises.

    Everything the retried region needs is reduced to identifiers here — which is
    the production shape too, since the boundary accepts only inert data.
    """
    target = tmp_path / "target.txt"
    target.write_text("bytes", encoding="utf-8")
    conn = new_conn(tmp_path)
    runtime, _db, _executions = make_runtime(conn)
    connector = fs_connector(tmp_path)
    with pytest.raises(ApprovalPendingError) as pending:
        runtime.execute(
            connector, _delete(target), CONTEXT,
            operation_key="gate26-key", wait_for_approval=False,
        )
    approve(conn, pending.value.approval_id)
    request = ApprovalClaimRequest(
        execution=ExecutionClaimRequest(
            action_id=pending.value.action_id,
            decision_id=pending.value.decision_id,
            approval_id=pending.value.approval_id,
            executor_type="agent_runtime",
            executor_id="agent-runtime",
            request_id="gate26-request",
            operation_key="gate26-key",
            connector_name=connector.name,
            capability_id="cap_gate26",
            operation_id="op_gate26",
            actor_id=ACTOR.actor_id,
        ),
        active_policy_version=_policy_version(conn, pending.value.decision_id),
    )
    return conn, request


def _policy_version(conn: sqlite3.Connection, decision_id: str) -> str:
    row = conn.execute(
        "SELECT policy_version FROM decisions WHERE decision_id = ?", (decision_id,)
    ).fetchone()
    return str(row[0])


def _counts(conn: sqlite3.Connection) -> tuple[int, int]:
    executions = conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0]
    consumed = conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE event_type = "
        "'approval_authorization_consumed'"
    ).fetchone()[0]
    return executions, consumed


class _Lock:
    """A real competing writer, released after a delay on its own connection."""

    def __init__(self, database: Path, hold_seconds: float | None) -> None:
        # check_same_thread=False because the timer thread releases it; without
        # it the rollback raises ProgrammingError and the lock is never freed.
        self._conn = sqlite3.connect(
            str(database), timeout=30, check_same_thread=False
        )
        self._conn.execute("PRAGMA busy_timeout = 30000")
        self._conn.execute("BEGIN IMMEDIATE")
        self._timer: threading.Timer | None = None
        if hold_seconds is not None:
            self._timer = threading.Timer(hold_seconds, self.release)
            self._timer.daemon = True
            self._timer.start()

    def release(self) -> None:
        try:
            self._conn.rollback()
        except sqlite3.Error:  # pragma: no cover - the connection may be closed
            pass

    def close(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
        self.release()
        self._conn.close()


# ---------------------------------------------------------------------------
# The busy matrix
# ---------------------------------------------------------------------------


def test_busy_before_commit_then_success_commits_once(tmp_path, monkeypatch):
    """A genuinely contended attempt is retried, and succeeds exactly once.

    The short busy_timeout is what makes this deterministic: with the production
    5 s timeout, SQLite would simply serialise the two writers and the retry path
    would never run at all.
    """
    conn, request = _seed_approved_claim(tmp_path)
    conn.execute("PRAGMA busy_timeout = 40")
    attempts: list[float] = []

    def counted(_seconds: float) -> None:
        # Records the attempt and advances real time, so the competing writer
        # can actually finish. Only the backoff boundary is instrumented; the
        # operation under test is untouched.
        attempts.append(_seconds)
        time.sleep(0.15)

    monkeypatch.setattr(_loop, "_sleep", counted)

    lock = _Lock(tmp_path / "voscus.db", hold_seconds=0.3)
    try:
        claim = claim_execution_with_approval(conn, request, IMMEDIATE)
    finally:
        lock.close()

    assert attempts, "the attempt was never retried; contention did not bite"
    assert claim.execution_id
    executions, consumed = _counts(conn)
    assert executions == 1
    assert consumed == 1
    conn.close()


def test_busy_exhaustion_commits_nothing_and_preserves_the_cause(tmp_path, monkeypatch):
    """An exhausted budget must leave the database exactly as it was."""
    conn, request = _seed_approved_claim(tmp_path)
    before = _counts(conn)
    conn.execute("PRAGMA busy_timeout = 40")
    monkeypatch.setattr(_loop, "_sleep", lambda _seconds: None)

    lock = _Lock(tmp_path / "voscus.db", hold_seconds=None)
    try:
        with pytest.raises(SqliteBusyError) as exhausted:
            claim_execution_with_approval(
                conn, request, RetryPolicy(max_retries=2, base_delay_ms=0)
            )
    finally:
        lock.close()

    assert isinstance(exhausted.value.__cause__, sqlite3.OperationalError)
    assert not isinstance(exhausted.value.__cause__, SqliteBusyError)
    assert _counts(conn) == before, "an exhausted retry committed something"
    conn.close()


def test_a_committed_attempt_is_never_replayed(tmp_path, monkeypatch):
    """Anything raised after the commit is outside the retry-catching region.

    The loop's ``try/except/else`` is what guarantees this: once
    ``owned_transaction`` exits cleanly, control has left the ``try``. A busy
    error raised from there propagates to recovery rather than re-running a
    transaction that already committed.
    """
    conn, request = _seed_approved_claim(tmp_path)
    monkeypatch.setattr(_loop, "_sleep", lambda _seconds: None)
    claim = claim_execution_with_approval(conn, request, IMMEDIATE)
    assert _counts(conn) == (1, 1)

    # A second call is a genuine replay attempt. It returns the SAME claim
    # rather than re-running anything: the execution row replays on its
    # idempotency key, and the approval binding is revalidated and found to
    # already name that execution. Nothing is created and nothing is re-spent —
    # which is the property this test exists to pin.
    replayed = claim_execution_with_approval(conn, request, IMMEDIATE)
    assert replayed.execution_id == claim.execution_id
    assert replayed.consumed.execution_id == claim.execution_id
    assert replayed.consumed.consumed_at == claim.consumed.consumed_at
    assert _counts(conn) == (1, 1), "a committed claim was replayed"
    conn.close()


def test_non_busy_operational_error_is_not_retried(tmp_path, monkeypatch):
    """A schema failure must never be mistaken for contention."""
    conn, request = _seed_approved_claim(tmp_path)
    sleeps: list[float] = []
    monkeypatch.setattr(_loop, "_sleep", sleeps.append)
    conn.execute("ALTER TABLE executions RENAME TO executions_moved")

    with pytest.raises(sqlite3.OperationalError) as failure:
        claim_execution_with_approval(conn, request, IMMEDIATE)

    assert not isinstance(failure.value, SqliteBusyError)
    assert sleeps == [], "a non-busy failure was retried"
    conn.close()


# ---------------------------------------------------------------------------
# Structural refusals
# ---------------------------------------------------------------------------


def test_retry_refuses_to_run_inside_a_transaction_it_does_not_own(tmp_path):
    """Nested ownership would remove the rollback between attempts."""
    conn, request = _seed_approved_claim(tmp_path)
    with owned_transaction(conn):
        with pytest.raises(RetryScopeError, match="does not own"):
            claim_execution_with_approval(conn, request, IMMEDIATE)
    assert _counts(conn) == (0, 0)
    conn.close()


def test_the_connection_must_be_exactly_a_connection(tmp_path):
    """The one trusted behaviour-bearing input is checked, not annotated."""

    class _Pretender(sqlite3.Connection):
        """A subclass is still not the exact type the boundary accepts."""

    conn, request = _seed_approved_claim(tmp_path)
    with pytest.raises(TypeError, match="exact sqlite3.Connection"):
        claim_execution_with_approval("not-a-connection", request, IMMEDIATE)
    impostor = _Pretender(str(tmp_path / "other.db"))
    try:
        with pytest.raises(TypeError, match="exact sqlite3.Connection"):
            claim_execution_with_approval(impostor, request, IMMEDIATE)
    finally:
        impostor.close()
    conn.close()


def test_requests_reject_behaviour_bearing_and_mistyped_fields():
    """Annotations do not enforce; __post_init__ does."""
    fields = {
        "action_id": "a", "decision_id": "d", "executor_type": "t",
        "executor_id": "e", "request_id": "r", "operation_key": "k",
        "connector_name": "c", "capability_id": "cap", "operation_id": "op",
        "actor_id": "actor",
    }
    assert ExecutionClaimRequest(**fields)

    with pytest.raises(TypeError, match="must not be callable"):
        ExecutionClaimRequest(**{**fields, "action_id": len})
    with pytest.raises(TypeError, match="must be exactly str"):
        ExecutionClaimRequest(**{**fields, "action_id": 7})
    with pytest.raises(ValueError, match="exceeds"):
        ExecutionClaimRequest(**{**fields, "action_id": "x" * 1000})
    with pytest.raises(TypeError, match="must be exactly int"):
        RetryPolicy(max_retries=True, base_delay_ms=0)  # bool is not an int here
    with pytest.raises(ValueError, match="must not be negative"):
        RetryPolicy(max_retries=-1, base_delay_ms=0)


def test_a_request_subclass_is_refused_at_the_boundary(tmp_path):
    """A subclass could override behaviour, so exact typing is enforced."""

    class _Sneaky(ApprovalClaimRequest):
        """Structurally identical, and therefore still not accepted."""

    conn, request = _seed_approved_claim(tmp_path)
    disguised = _Sneaky(
        execution=request.execution,
        active_policy_version=request.active_policy_version,
    )
    with pytest.raises(TypeError, match="exact ApprovalClaimRequest"):
        claim_execution_with_approval(conn, disguised, IMMEDIATE)
    conn.close()
