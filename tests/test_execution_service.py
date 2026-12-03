"""ExecutionService tests: lifecycle, authorization, idempotency, concurrency,
reconciliation, retry, and audit.

Runs against a real (in-memory) SQLite database seeded through the Phase 0
evaluation path so decisions/approvals are genuine rows.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest

from tests.factories import make_action, make_policy_set
from voscus.db import domain_store as ds
from voscus.db.errors import (
    ApprovalExpiredError,
    ApprovalRequiredError,
    ExecutionAttemptConflictError,
    ExecutionNotAuthorizedError,
    ExecutionNotFoundError,
    ExecutionTransitionError,
    IdempotencyConflictError,
    ReauthorizationRequiredError,
)
from voscus.db.execution_authorization import authorize_execution_atomically
from voscus.db.execution_service import ExecutionService
from voscus.domain_model.execution import ExecutionValidationError
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db, initialize_db
from voscus.engine.orchestrator import evaluate_action
from voscus.engine.policy_engine import PolicyRule

NOW = datetime(2026, 7, 22, 12, 0, tzinfo=UTC)
_PERM = "permission_grant"
# The version make_policy_set() stamps on every decision it evaluates, and
# therefore the version escalations.policy_version binds an approval to.
POLICY_VERSION = make_policy_set().policy_version
# The canonical UTC format store.py writes timestamps in.
_TS_FORMAT = "%Y-%m-%d %H:%M:%S"


@dataclass
class Env:
    conn: object
    db: DatabaseService
    ex: ExecutionService

    def _persist(self, action, policy_set):
        result = evaluate_action(action=action, policy_set=policy_set)
        return self.db.persist_evaluation(action=action, evaluation=result, request_id="seed")

    def seed_allow(self):
        action = make_action(id=uuid.uuid4())
        aid, did, esc = self._persist(action, make_policy_set())
        assert esc is None
        return aid, did

    def seed_block(self):
        rule = PolicyRule(id="blk", conditions={"action_type": "code_write"}, reason="x", description=None)
        action = make_action(id=uuid.uuid4())
        aid, did, _ = self._persist(action, make_policy_set(hard_blocks=(rule,)))
        return aid, did

    def seed_escalate(self, *, approve=False):
        rule = PolicyRule(id="esc", conditions={"action_type": _PERM}, reason="x", description=None)
        action = make_action(id=uuid.uuid4(), action_type=_PERM)
        aid, did, esc = self._persist(action, make_policy_set(require_approval=(rule,)))
        assert esc is not None
        if approve:
            # api_authenticated is the ONLY provenance that may authorize an
            # execution; a self-asserted reviewer string is recorded but refused.
            self.db.resolve_approval(
                approval_id=esc, outcome="approved", reason="ok",
                reviewed_by="alice", identity_source="api_authenticated",
            )
        return aid, did, esc

    def authorize_escalate(self, execution_id, *, now=NOW, policy_version=POLICY_VERSION):
        """Authorize through the single-use primitive every path now shares.

        ExecutionService.authorize_execution alone cannot authorize an ESCALATE
        execution any more: migration 030's trigger refuses the status change
        unless the approval is consumed and bound to that execution.
        """
        return authorize_execution_atomically(
            self.conn, execution_id=execution_id,
            active_policy_version=policy_version,
            capability_id=f"api_authorization_{uuid.uuid4()}", now=now,
        ).execution


    def seed_escalate_raised_at(self, raised_at, *, approve=False):
        """An ESCALATE decision whose approval was *raised* at ``raised_at``.

        Assembled from the store primitives rather than through
        ``persist_evaluation`` for one reason: that path creates the escalation
        itself, stamped now, and migration 041 makes an approval's created_at
        immutable. A test that needs an approval old enough for its deadline to
        have passed has to record it that way -- it cannot be aged after the
        fact. ``set_expiry`` then only has to move the deadline, which stays
        writable.
        """
        from tests.approvals_support import record_escalation_at  # noqa: PLC0415
        from voscus.db.store import record_action, record_decision  # noqa: PLC0415

        rule = PolicyRule(
            id="esc", conditions={"action_type": _PERM}, reason="x", description=None,
        )
        action = make_action(id=uuid.uuid4(), action_type=_PERM)
        result = evaluate_action(
            action=action, policy_set=make_policy_set(require_approval=(rule,))
        )
        with self.conn:
            aid = record_action(self.conn, action)
            did = record_decision(self.conn, aid, result.decision_result)
            esc = record_escalation_at(
                self.conn, did,
                created_at=raised_at.strftime(_TS_FORMAT),
                role="admin", urgency="medium",
                policy_version=result.decision_result.policy_version,
            )
        if approve:
            self.db.resolve_approval(
                approval_id=esc, outcome="approved", reason="ok",
                reviewed_by="alice", identity_source="api_authenticated",
            )
        return aid, did, esc

    def set_expiry(self, escalation_id, when):
        # Only valid BEFORE the approval is consumed: migration 030 freezes a
        # consumed authorization outright, so rewriting expires_at afterwards
        # raises. That matches production, where nothing rewrites a spent
        # approval — tests that need a post-authorization expiry set the deadline
        # up front and advance `now` instead.
        #
        # Only the DEADLINE moves. The approval's created_at is immutable
        # (migration 041), so callers that need a `when` in the past seed the
        # approval with `seed_escalate_raised_at`, which records it as raised
        # early enough that expires_at >= created_at still holds.
        #
        # Written in the CANONICAL stored format, not isoformat(): store.py
        # writes expires_at as "%Y-%m-%d %H:%M:%S" and the authorization checks
        # compare it as a string, so an ISO value with its 'T' separator would
        # sort as "not yet expired" and silently make the test vacuous.
        with self.conn:
            self.conn.execute(
                "UPDATE escalations SET expires_at = ? WHERE escalation_id = ?",
                (when.strftime(_TS_FORMAT), escalation_id),
            )

    def audit_count(self, event_type):
        return self.conn.execute(
            "SELECT COUNT(*) c FROM audit_log WHERE event_type = ?", (event_type,)
        ).fetchone()["c"]


@pytest.fixture
def env():
    conn = connect_db(":memory:")
    initialize_db(conn)
    yield Env(conn=conn, db=DatabaseService(conn), ex=ExecutionService(conn))
    conn.close()


def _create_allow(env, **kw):
    aid, did = env.seed_allow()
    kw.setdefault("idempotency_key", f"idem-{uuid.uuid4()}")
    return env.ex.create_execution(
        action_id=aid, decision_id=did, executor_type="connector", executor_id="gh1",
        request_id="r-create", **kw,
    )


# --- Happy-path lifecycle (one named op per edge) ---------------------------


def test_full_allow_lifecycle(env):
    e = _create_allow(env)
    assert e.status.value == "pending"
    e = env.ex.authorize_execution(e.execution_id, now=NOW)
    assert e.status.value == "authorized" and e.authorized_at is not None
    e = env.ex.start_execution(e.execution_id, now=NOW)
    assert e.status.value == "executing" and e.started_at is not None
    e = env.ex.complete_execution(e.execution_id, result_summary="done", now=NOW)
    assert e.status.value == "succeeded" and e.completed_at is not None


@pytest.mark.parametrize("from_status", ["pending", "authorized", "executing"])
def test_fail_execution_from_each_pre_terminal(env, from_status):
    e = _create_allow(env)
    if from_status in ("authorized", "executing"):
        e = env.ex.authorize_execution(e.execution_id, now=NOW)
    if from_status == "executing":
        e = env.ex.start_execution(e.execution_id, now=NOW)
    e = env.ex.fail_execution(e.execution_id, failure_code="boom", now=NOW)
    assert e.status.value == "failed" and e.failure_code == "boom"


@pytest.mark.parametrize("from_status", ["pending", "authorized"])
def test_cancel_execution_pre_dispatch(env, from_status):
    e = _create_allow(env)
    if from_status == "authorized":
        e = env.ex.authorize_execution(e.execution_id, now=NOW)
    e = env.ex.cancel_execution(e.execution_id, reason="user aborted", now=NOW)
    assert e.status.value == "cancelled"
    assert e.cancelled_at is not None and e.completed_at is not None
    assert e.cancellation_reason == "user aborted"


def test_cancel_execution_refuses_executing(env):
    e = _create_allow(env)
    e = env.ex.authorize_execution(e.execution_id, now=NOW)
    e = env.ex.start_execution(e.execution_id, now=NOW)
    with pytest.raises(ExecutionTransitionError):
        env.ex.cancel_execution(e.execution_id, reason="nope", now=NOW)
    # unchanged
    assert env.ex.get_execution(e.execution_id).status.value == "executing"
    assert env.audit_count("execution_transition_rejected") == 1


def test_confirm_execution_cancelled_requires_confirmation(env):
    e = _create_allow(env)
    e = env.ex.authorize_execution(e.execution_id, now=NOW)
    e = env.ex.start_execution(e.execution_id, now=NOW)
    with pytest.raises(ExecutionTransitionError):
        env.ex.confirm_execution_cancelled(
            e.execution_id, reason="stop", confirmed_by_executor=False, now=NOW
        )
    assert env.ex.get_execution(e.execution_id).status.value == "executing"
    e = env.ex.confirm_execution_cancelled(
        e.execution_id, reason="executor confirmed no-op", confirmed_by_executor=True, now=NOW
    )
    assert e.status.value == "cancelled"


def test_timeout_and_unknown_from_executing(env):
    e = _create_allow(env)
    e = env.ex.authorize_execution(e.execution_id, now=NOW)
    e = env.ex.start_execution(e.execution_id, now=NOW)
    to = env.ex.mark_execution_timed_out(e.execution_id, now=NOW)
    assert to.status.value == "timed_out" and to.timed_out_at is not None

    e2 = _create_allow(env)
    e2 = env.ex.authorize_execution(e2.execution_id, now=NOW)
    e2 = env.ex.start_execution(e2.execution_id, now=NOW)
    un = env.ex.mark_execution_unknown(e2.execution_id, now=NOW)
    assert un.status.value == "unknown" and un.unknown_at is not None


# --- Authorization matrix ---------------------------------------------------


def test_allow_and_warn_authorize_without_approval(env):
    e = _create_allow(env)
    e = env.ex.authorize_execution(e.execution_id, now=NOW)
    assert e.status.value == "authorized"


def test_block_disposition_denies_and_audits_rejection(env):
    aid, did = env.seed_block()
    e = env.ex.create_execution(
        action_id=aid, decision_id=did, executor_type="connector", executor_id="gh1",
        request_id="r-b", idempotency_key="idem-block",
    )
    with pytest.raises(ExecutionNotAuthorizedError):
        env.ex.authorize_execution(e.execution_id, now=NOW)
    assert env.audit_count("execution_transition_rejected") == 1
    assert env.ex.get_execution(e.execution_id).status.value == "pending"


def test_escalate_requires_approval(env):
    aid, did, esc = env.seed_escalate(approve=False)
    e = env.ex.create_execution(
        action_id=aid, decision_id=did, approval_id=esc, executor_type="connector",
        executor_id="gh1", request_id="r-e", idempotency_key="idem-escalate-pending",
    )
    with pytest.raises(ApprovalRequiredError):
        env.ex.authorize_execution(e.execution_id, now=NOW)


def test_escalate_authorizes_with_approved_approval(env):
    aid, did, esc = env.seed_escalate(approve=True)
    e = env.ex.create_execution(
        action_id=aid, decision_id=did, approval_id=esc, executor_type="connector",
        executor_id="gh1", request_id="r-e", idempotency_key="idem-escalate-approved",
    )
    e = env.authorize_escalate(e.execution_id)
    assert e.status.value == "authorized"
    # The approval is now SPENT, and spent on exactly this execution.
    row = env.conn.execute(
        "SELECT authorization_execution_id, authorization_consumed_at "
        "FROM escalations WHERE escalation_id = ?", (esc,)
    ).fetchone()
    assert row["authorization_execution_id"] == e.execution_id
    assert row["authorization_consumed_at"] is not None


def test_rejected_approval_denies(env):
    aid, did, esc = env.seed_escalate(approve=False)
    env.db.resolve_approval(approval_id=esc, outcome="rejected", reason="no", reviewed_by="bob")
    e = env.ex.create_execution(
        action_id=aid, decision_id=did, approval_id=esc, executor_type="connector",
        executor_id="gh1", request_id="r-e", idempotency_key="idem-escalate-rejected",
    )
    with pytest.raises(ApprovalRequiredError):
        env.ex.authorize_execution(e.execution_id, now=NOW)


def test_expired_approval_denies(env):
    aid, did, esc = env.seed_escalate_raised_at(NOW - timedelta(hours=2), approve=True)
    env.set_expiry(esc, NOW - timedelta(minutes=1))
    e = env.ex.create_execution(
        action_id=aid, decision_id=did, approval_id=esc, executor_type="connector",
        executor_id="gh1", request_id="r-e", idempotency_key="idem-escalate-expired",
    )
    with pytest.raises(ApprovalExpiredError):
        env.ex.authorize_execution(e.execution_id, now=NOW)


def test_allow_execution_carrying_an_approval_is_denied(env):
    # An ALLOW decision with a stray approval_id must not authorize.
    aid, did = env.seed_allow()
    _aid2, _did2, esc = env.seed_escalate(approve=True)
    e = env.ex.create_execution(
        action_id=aid, decision_id=did, approval_id=esc, executor_type="connector",
        executor_id="gh1", request_id="r-a", idempotency_key="idem-allow-stray",
    )
    with pytest.raises(ExecutionNotAuthorizedError):
        env.ex.authorize_execution(e.execution_id, now=NOW)


def test_approval_for_a_different_decision_denies(env):
    aid, did, _esc = env.seed_escalate(approve=True)
    _aid2, _did2, esc_other = env.seed_escalate(approve=True)
    e = env.ex.create_execution(
        action_id=aid, decision_id=did, approval_id=esc_other, executor_type="connector",
        executor_id="gh1", request_id="r-e", idempotency_key="idem-wrong-decision",
    )
    with pytest.raises(ExecutionNotAuthorizedError):
        env.ex.authorize_execution(e.execution_id, now=NOW)


def test_cross_project_reference_denied(env):
    from voscus.domain_model.project import Project

    from voscus.db.lifecycle_service import SessionRunLifecycleService
    from tests.project_provisioning import provision_project

    aid, did = env.seed_allow()
    p2 = Project(name="p2")
    # A real Session and Run in p1: Phase 2 forbids project-only linkage, and
    # the decision must be linked before the execution can contradict it.
    provision_project(env.conn, project_key="cross-project-p1", agent_ids=("agent-1",))
    lifecycle = SessionRunLifecycleService(env.conn)
    with env.conn:
        session, _ = lifecycle.start_session(
            agent_id="agent-1", project_scope="cross-project-p1",
            agent_name="agent", metadata={}, operation_key="cross-project-session",
        )
        run, _ = lifecycle.start_run(
            session.session_id, agent_id="agent-1", project_scope="cross-project-p1",
            objective="cross project", metadata={}, operation_key="cross-project-run",
        )
    with env.conn:
        ds.insert_project(env.conn, p2)
        ds.link_action_hierarchy(
            env.conn, aid, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        )
        ds.link_decision_hierarchy(
            env.conn, did, project_id=session.project_id,
            session_id=session.session_id, run_id=run.run_id,
        )
    e = env.ex.create_execution(
        action_id=aid, decision_id=did, project_id=p2.project_id, executor_type="connector",
        executor_id="gh1", request_id="r-x", idempotency_key="idem-cross-project",
    )
    with pytest.raises(ExecutionNotAuthorizedError):
        env.ex.authorize_execution(e.execution_id, now=NOW)


# --- Dispatch expiration re-check -------------------------------------------


def test_approval_expiring_between_authorize_and_start_cancels(env):
    # Raised relative to NOW, the fixed clock this file reasons in. Seeding
    # through the default path stamps created_at from the real wall clock,
    # which is weeks AFTER NOW -- so even NOW + 1min would be a deadline
    # before the approval existed.
    aid, did, esc = env.seed_escalate_raised_at(NOW - timedelta(hours=2), approve=True)
    e = env.ex.create_execution(
        action_id=aid, decision_id=did, approval_id=esc, executor_type="connector",
        executor_id="gh1", request_id="r-e", idempotency_key="idem-expiry-race",
    )
    # The deadline is set up front and the clock advanced, rather than rewriting
    # a spent approval: migration 030 freezes a consumed authorization outright.
    env.set_expiry(esc, NOW + timedelta(minutes=1))
    e = env.authorize_escalate(e.execution_id)  # valid at authorization
    e = env.ex.start_execution(e.execution_id, now=NOW + timedelta(minutes=2))
    assert e.status.value == "cancelled"
    assert e.cancellation_reason == "approval_expired_before_dispatch"


# --- Idempotency ------------------------------------------------------------


def test_same_key_same_request_replays(env):
    aid, did = env.seed_allow()
    kw = dict(action_id=aid, decision_id=did, executor_type="connector", executor_id="gh1",
              idempotency_key="K", project_id=None)
    e1 = env.ex.create_execution(request_id="r1", **kw)
    e2 = env.ex.create_execution(request_id="r2", **kw)
    assert e1.execution_id == e2.execution_id
    # Exactly one row and one creation audit event (executor integration is out
    # of scope, so we assert one record + one audit, not one external side effect).
    assert env.conn.execute("SELECT COUNT(*) c FROM executions").fetchone()["c"] == 1
    assert env.audit_count("execution_recorded") == 1


def test_same_key_different_request_conflicts(env):
    aid, did = env.seed_allow()
    env.ex.create_execution(action_id=aid, decision_id=did, executor_type="connector",
                            executor_id="gh1", request_id="r1", idempotency_key="K")
    with pytest.raises(IdempotencyConflictError):
        env.ex.create_execution(action_id=aid, decision_id=did, executor_type="connector",
                                executor_id="DIFFERENT", request_id="r2", idempotency_key="K")


def test_direct_creation_rejects_missing_or_blank_key(env):
    aid, did = env.seed_allow()
    for key in (None, "", "   "):
        with pytest.raises(ExecutionValidationError):
            env.ex.create_execution(
                action_id=aid, decision_id=did, executor_type="connector",
                executor_id="gh1", request_id="r-key", idempotency_key=key,  # type: ignore[arg-type]
            )


def test_different_keys_cannot_fork_one_decision(env):
    aid, did = env.seed_allow()
    env.ex.create_execution(
        action_id=aid, decision_id=did, executor_type="connector",
        executor_id="gh1", request_id="r1", idempotency_key="root-1",
    )
    with pytest.raises(ExecutionAttemptConflictError):
        env.ex.create_execution(
            action_id=aid, decision_id=did, executor_type="connector",
            executor_id="gh1", request_id="r2", idempotency_key="root-2",
        )


def test_unrelated_integrity_error_is_not_masked_as_idempotency(env):
    # A bad decision_id (FK violation) with an idempotency_key must surface the
    # real IntegrityError, not a masked idempotency response.
    import sqlite3

    aid, _did = env.seed_allow()
    with pytest.raises(sqlite3.IntegrityError):
        env.ex.create_execution(
            action_id=aid, decision_id=str(uuid.uuid4()), executor_type="connector",
            executor_id="gh1", request_id="r", idempotency_key="K-unrelated",
        )


def test_request_fingerprint_is_server_computed_not_a_parameter(env):
    aid, did = env.seed_allow()
    with pytest.raises(TypeError):
        env.ex.create_execution(  # type: ignore[call-arg]
            action_id=aid, decision_id=did, executor_type="connector", executor_id="gh1",
            request_id="r", idempotency_key="idem-forged-fingerprint",
            request_fingerprint="caller-supplied",
        )


# --- Concurrency / CAS ------------------------------------------------------


def test_cas_primitive_rejects_wrong_expected_status(env):
    e = _create_allow(env)  # PENDING
    # Wrong expectation -> 0 rows.
    assert ds.cas_update_execution_status(
        env.conn, e.execution_id, expected_status="authorized",
        updates={"status": "failed"},
    ) == 0
    # Correct expectation -> 1 row.
    with env.conn:
        assert ds.cas_update_execution_status(
            env.conn, e.execution_id, expected_status="pending",
            updates={"status": "failed", "completed_at": NOW.isoformat(), "failure_code": "x"},
        ) == 1


def test_terminal_state_cannot_be_overwritten(env):
    e = _create_allow(env)
    e = env.ex.authorize_execution(e.execution_id, now=NOW)
    e = env.ex.start_execution(e.execution_id, now=NOW)
    e = env.ex.complete_execution(e.execution_id, now=NOW)
    with pytest.raises(ExecutionTransitionError):
        env.ex.fail_execution(e.execution_id, failure_code="late", now=NOW)
    assert env.ex.get_execution(e.execution_id).status.value == "succeeded"


def test_missing_execution_raises_not_found(env):
    with pytest.raises(ExecutionNotFoundError):
        env.ex.start_execution(str(uuid.uuid4()))


def test_invalid_transition_is_audited_and_rejected(env):
    e = _create_allow(env)  # PENDING; start requires AUTHORIZED
    with pytest.raises(ExecutionTransitionError):
        env.ex.start_execution(e.execution_id, now=NOW)
    assert env.audit_count("execution_transition_rejected") == 1


# --- Reconciliation ---------------------------------------------------------


def _to_timed_out(env):
    e = _create_allow(env)
    e = env.ex.authorize_execution(e.execution_id, now=NOW)
    e = env.ex.start_execution(e.execution_id, now=NOW)
    return env.ex.mark_execution_timed_out(e.execution_id, now=NOW)


@pytest.mark.parametrize("outcome", ["succeeded", "failed", "unknown"])
def test_reconcile_timed_out(env, outcome):
    e = _to_timed_out(env)
    kw = {"failure_code": "confirmed_fail"} if outcome == "failed" else {}
    r = env.ex.reconcile_execution(e.execution_id, observed_outcome=outcome, now=NOW, **kw)
    assert r.status.value == outcome
    assert r.last_reconciliation_attempt_at is not None


def test_reconcile_unknown_unresolved_stays_unknown_and_audits(env):
    e = _to_timed_out(env)
    e = env.ex.reconcile_execution(e.execution_id, observed_outcome="unknown", now=NOW)
    assert e.status.value == "unknown"
    # Second attempt stays UNKNOWN and records a reconciliation-attempted event.
    later = NOW + timedelta(minutes=5)
    e2 = env.ex.reconcile_execution(
        e.execution_id, observed_outcome="unknown", evidence={"checked": "connector"}, now=later
    )
    assert e2.status.value == "unknown"
    assert e2.last_reconciliation_attempt_at is not None
    assert env.audit_count("execution_reconciliation_attempted") == 1


def test_reconcile_unknown_resolves_to_success(env):
    e = _to_timed_out(env)
    e = env.ex.reconcile_execution(e.execution_id, observed_outcome="unknown", now=NOW)
    e = env.ex.reconcile_execution(e.execution_id, observed_outcome="succeeded", now=NOW)
    assert e.status.value == "succeeded"


def test_reconcile_non_reconcilable_rejected(env):
    e = _create_allow(env)
    with pytest.raises(ExecutionTransitionError):
        env.ex.reconcile_execution(e.execution_id, observed_outcome="succeeded", now=NOW)


# --- Retry ------------------------------------------------------------------


@pytest.mark.parametrize("terminal", ["failed", "cancelled"])
def test_retry_from_failed_or_cancelled_creates_new_record(env, terminal):
    e = _create_allow(env)
    e = env.ex.authorize_execution(e.execution_id, now=NOW)
    if terminal == "failed":
        e = env.ex.start_execution(e.execution_id, now=NOW)
        e = env.ex.fail_execution(e.execution_id, failure_code="boom", now=NOW)
    else:
        e = env.ex.cancel_execution(e.execution_id, reason="stop", now=NOW)
    retry = env.ex.create_retry(
        e.execution_id, request_id="retry-1", idempotency_key="idem-retry-1", now=NOW
    )
    assert retry.execution_id != e.execution_id
    assert retry.retry_of_execution_id == e.execution_id
    assert retry.attempt_number == 2
    assert retry.status.value == "pending"
    # Original untouched.
    assert env.ex.get_execution(e.execution_id).status.value == terminal


@pytest.mark.parametrize("terminal", ["succeeded", "timed_out", "unknown"])
def test_retry_refused_from_non_retryable(env, terminal):
    e = _create_allow(env)
    e = env.ex.authorize_execution(e.execution_id, now=NOW)
    e = env.ex.start_execution(e.execution_id, now=NOW)
    if terminal == "succeeded":
        e = env.ex.complete_execution(e.execution_id, now=NOW)
    elif terminal == "timed_out":
        e = env.ex.mark_execution_timed_out(e.execution_id, now=NOW)
    else:
        e = env.ex.mark_execution_unknown(e.execution_id, now=NOW)
    with pytest.raises(ExecutionTransitionError):
        env.ex.create_retry(
            e.execution_id, request_id="retry-x", idempotency_key="idem-retry-x", now=NOW
        )


def test_retry_of_escalated_with_expired_approval_requires_reauthorization(env):
    """Expiry alone blocks a retry, independently of consumption.

    The parent is cancelled while still PENDING, so its Approval was never
    spent — the only thing standing between it and a retry is that it expired.
    """
    aid, did, esc = env.seed_escalate_raised_at(NOW - timedelta(hours=2), approve=True)
    e = env.ex.create_execution(
        action_id=aid, decision_id=did, approval_id=esc, executor_type="connector",
        executor_id="gh1", request_id="r-e", idempotency_key="idem-expired-retry-root",
    )
    e = env.ex.cancel_execution(e.execution_id, reason="never_started", now=NOW)
    env.set_expiry(esc, NOW - timedelta(minutes=1))  # unspent, but expired
    with pytest.raises(ReauthorizationRequiredError):
        env.ex.create_retry(
            e.execution_id, request_id="retry-1", idempotency_key="idem-expired-retry",
            now=NOW, active_policy_version=POLICY_VERSION,
        )


def test_retry_of_escalated_execution_requires_a_fresh_approval(env):
    """An Approval authorizes at most ONE Execution, so a retry cannot inherit it.

    The parent consumed the Approval when it was authorized. A retry is a
    distinct Execution, so reusing that Approval would be a second
    authorization. It is refused at create_retry — before a PENDING row that
    could never be authorized is written — using the existing
    ReauthorizationRequiredError contract.
    """
    aid, did, esc = env.seed_escalate(approve=True)
    e = env.ex.create_execution(
        action_id=aid, decision_id=did, approval_id=esc, executor_type="connector",
        executor_id="gh1", request_id="r-e", idempotency_key="idem-valid-retry-root",
    )
    e = env.authorize_escalate(e.execution_id)
    e = env.ex.start_execution(e.execution_id, now=NOW)
    e = env.ex.fail_execution(e.execution_id, failure_code="boom", now=NOW)

    with pytest.raises(ReauthorizationRequiredError):
        env.ex.create_retry(
            e.execution_id, request_id="retry-1", idempotency_key="idem-valid-retry",
            now=NOW, active_policy_version=POLICY_VERSION,
        )
    # No orphaned attempt was created for the refused retry.
    assert env.conn.execute(
        "SELECT COUNT(*) c FROM executions WHERE retry_of_execution_id = ?",
        (e.execution_id,),
    ).fetchone()["c"] == 0


def test_retry_after_pre_authorization_cancellation_may_reuse_the_approval(env):
    """A never-consumed Approval is still spendable.

    Cancelling a PENDING execution never reached authorization, so the Approval
    was never spent. It remains fully valid and may seed exactly one retry —
    the single-use budget is untouched, not merely unenforced.
    """
    aid, did, esc = env.seed_escalate(approve=True)
    e = env.ex.create_execution(
        action_id=aid, decision_id=did, approval_id=esc, executor_type="connector",
        executor_id="gh1", request_id="r-e", idempotency_key="idem-precancel-root",
    )
    e = env.ex.cancel_execution(e.execution_id, reason="changed_my_mind", now=NOW)
    assert env.conn.execute(
        "SELECT authorization_consumed_at a FROM escalations WHERE escalation_id = ?",
        (esc,),
    ).fetchone()["a"] is None

    retry = env.ex.create_retry(
        e.execution_id, request_id="retry-1", idempotency_key="idem-precancel-retry",
        now=NOW, active_policy_version=POLICY_VERSION,
    )
    assert retry.approval_id == esc
    retry = env.authorize_escalate(retry.execution_id)
    assert retry.status.value == "authorized"


# --- Audit content ----------------------------------------------------------


def test_transition_audit_events_recorded_without_secrets(env):
    e = _create_allow(env)
    e = env.ex.authorize_execution(e.execution_id, now=NOW)
    e = env.ex.start_execution(e.execution_id, now=NOW)
    e = env.ex.complete_execution(e.execution_id, now=NOW)
    # create + 3 transitions.
    assert env.audit_count("execution_recorded") == 1
    assert env.audit_count("execution_transitioned") == 3
    rows = env.conn.execute(
        "SELECT metadata_json FROM audit_log WHERE event_type = 'execution_transitioned'"
    ).fetchall()
    import json

    for row in rows:
        meta = json.loads(row["metadata_json"])
        assert meta["execution_id"] == e.execution_id
        assert meta["previous_status"] is not None and meta["new_status"] is not None
        assert "audit_schema_version" in meta


def test_audit_chain_stays_valid_across_executions(env):
    from voscus.db.audit_hash import verify_audit_chain

    e = _create_allow(env)
    e = env.ex.authorize_execution(e.execution_id, now=NOW)
    e = env.ex.start_execution(e.execution_id, now=NOW)
    env.ex.mark_execution_unknown(e.execution_id, now=NOW)
    assert verify_audit_chain(env.conn).valid is True
