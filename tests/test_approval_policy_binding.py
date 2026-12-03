"""Approval consumption fails closed on policy binding (audit Gate 1 item 2).

``consume_approval_for_execution`` used to take ``active_policy_version: str |
None = None`` and guard the whole policy check with ``if active_policy_version
is not None``. A caller that could not determine the active policy therefore
disabled the check silently — and every one of the three call sites reached it
through ``getattr(..., "policy_version", None)``, so a decision result missing
that attribute would have skipped policy binding entirely rather than refusing.

Missing policy information is now a refusal. These tests pin that, and pin the
positive path so the refusal cannot be "fixed" by making it unreachable.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from tests.approval_flow_support import APPROVER_ID, approve
from voscus.approvals.authorization import (
    ApprovalPolicyMismatchError,
    consume_approval_for_execution,
    verify_approval_is_authorizable,
)
from voscus.db.execution_authorization import consume_and_authorize
from voscus.db.execution_service import ExecutionService
from voscus.db.store import connect_db, initialize_db
from voscus.db.txn import owned_transaction

_POLICY = "2026.06.09"


@pytest.fixture(name="conn")
def _conn(tmp_path):
    connection = connect_db(str(tmp_path / "policy.db"))
    initialize_db(connection)
    yield connection
    connection.close()


def _escalate_decision():
    """An ESCALATE DecisionResult — an escalation may only link to one."""
    from tests.factories import make_blast_radius, make_risk_score  # noqa: PLC0415
    from voscus.engine.decision_engine import DecisionResult  # noqa: PLC0415
    from voscus.engine.types import FinalDecision, PolicyDecision  # noqa: PLC0415

    return DecisionResult(
        decision=FinalDecision.ESCALATE,
        triggered_rules=("rule-1",),
        risk_scores=make_risk_score(),
        blast_radius=make_blast_radius(),
        explanation="needs review",
        policy_decision=PolicyDecision.ESCALATE,
        risk_threshold_triggered=None,
        policy_version=_POLICY,
    )


def _escalated(conn: sqlite3.Connection, *, policy_version: str | None = _POLICY,
               created_at: str | None = None, expires_at: str | None = None):
    """Persist an action/decision/escalation and approve it. Returns the ids."""
    from tests.approvals_support import record_escalation_at  # noqa: PLC0415
    from tests.factories import make_action  # noqa: PLC0415
    from voscus.db.store import (  # noqa: PLC0415
        create_escalation, record_action, record_decision,
    )

    with conn:
        action_id = record_action(conn, make_action())
        decision_id = record_decision(conn, action_id, _escalate_decision())
        if created_at is None:
            approval_id = create_escalation(
                conn, decision_id, role="admin", urgency="medium",
                policy_version=policy_version,
            )
        else:
            approval_id = record_escalation_at(
                conn, decision_id, created_at=created_at, expires_at=expires_at,
                role="admin", urgency="medium", policy_version=policy_version,
            )
    approve(conn, approval_id)
    return action_id, decision_id, approval_id


def _claim_execution(conn: sqlite3.Connection, action_id: str, decision_id: str,
                     approval_id: str) -> str:
    """Create the PENDING row only.

    Authorizing it is now inseparable from consuming the approval — migration
    030 refuses the status change unless the approval is already bound — so the
    transition belongs to _consume, not here.
    """
    service = ExecutionService(conn)
    return service.create_execution_checked(
        action_id=action_id, decision_id=decision_id, approval_id=approval_id,
        executor_type="test", executor_id="test", request_id="req_policy",
        idempotency_key="idem-policy-binding",
    ).execution.execution_id


def _consume(conn, ids, *, active_policy_version):
    action_id, decision_id, approval_id = ids
    execution_id = _claim_execution(conn, action_id, decision_id, approval_id)
    with owned_transaction(conn):
        return consume_and_authorize(
            conn, execution_id=execution_id, capability_id="cap_test",
            actor=APPROVER_ID, request_id="req_policy",
            active_policy_version=active_policy_version,
        ).consumed


# ---------------------------------------------------------------------------
# Fail closed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("missing", [None, ""], ids=["none", "empty"])
def test_consumption_refuses_when_the_active_policy_is_unknown(conn, missing):
    """The regression: an unknown active policy must refuse, not waive the check."""
    ids = _escalated(conn)
    with pytest.raises(ApprovalPolicyMismatchError, match="unavailable"):
        _consume(conn, ids, active_policy_version=missing)


def test_consumption_refuses_when_the_approval_records_no_policy(conn):
    """A legacy-shaped approval with no policy cannot be bound, so cannot be spent."""
    ids = _escalated(conn, policy_version=None)
    with pytest.raises(ApprovalPolicyMismatchError, match="no policy version"):
        _consume(conn, ids, active_policy_version=_POLICY)


def test_consumption_refuses_a_stale_policy(conn):
    ids = _escalated(conn, policy_version="2026.01.01")
    with pytest.raises(ApprovalPolicyMismatchError, match="granted under policy"):
        _consume(conn, ids, active_policy_version=_POLICY)


def test_refused_consumption_does_not_spend_the_approval(conn):
    """A refusal must leave the approval reusable once the mismatch is resolved."""
    ids = _escalated(conn, policy_version="2026.01.01")
    _action_id, _decision_id, approval_id = ids
    with pytest.raises(ApprovalPolicyMismatchError):
        _consume(conn, ids, active_policy_version=_POLICY)
    row = conn.execute(
        "SELECT authorization_consumed_at FROM escalations WHERE escalation_id = ?",
        (approval_id,),
    ).fetchone()
    assert row[0] is None, "a refused consumption must not mark the approval spent"


def test_verify_also_refuses_an_unknown_active_policy(conn):
    """The pre-check must not be laxer than the consumption it guards."""
    action_id, decision_id, approval_id = _escalated(conn)
    with pytest.raises(ApprovalPolicyMismatchError, match="unavailable"):
        verify_approval_is_authorizable(
            conn, approval_id=approval_id, decision_id=decision_id,
            action_id=action_id, active_policy_version=None,
        )


def test_active_policy_version_has_no_default(conn):
    """Omitting it must be a TypeError, not a silently skipped check."""
    import inspect  # noqa: PLC0415

    signature = inspect.signature(consume_approval_for_execution)
    parameter = signature.parameters["active_policy_version"]
    assert parameter.default is inspect.Parameter.empty, (
        "a default would let a caller omit policy binding by accident"
    )


# ---------------------------------------------------------------------------
# Positive path — the refusal must not be unreachable
# ---------------------------------------------------------------------------


def test_matching_policy_consumes_the_approval(conn):
    ids = _escalated(conn)
    consumed = _consume(conn, ids, active_policy_version=_POLICY)
    assert consumed.approval_id == ids[2]
    assert consumed.reviewer == APPROVER_ID
    row = conn.execute(
        "SELECT authorization_consumed_at, authorization_capability_id "
        "FROM escalations WHERE escalation_id = ?",
        (ids[2],),
    ).fetchone()
    assert row[0] is not None
    assert row[1] == "cap_test"


def test_expired_approval_still_refused_under_a_matching_policy(conn):
    """Policy binding must not become the only check that runs.

    Two layers refuse an expired approval and ExecutionService gets there first,
    at the execution claim, so the assertion is on the SECURITY PROPERTY — the
    approval is refused and left unspent — rather than on which layer caught it.
    Pinning one specific exception here would make the test fail the day the
    defence-in-depth ordering changes, without anything actually regressing.
    """
    # Recorded as raised two hours ago with a deadline an hour ago. The Approval
    # model rejects expires_at earlier than requested_at, and migration 041 makes
    # created_at immutable, so this has to be the row's history rather than an
    # edit applied to a fresh one.
    # The real sequence, in order: raised two hours ago with a deadline still
    # ahead of it, approved while valid, and only then overtaken by its deadline.
    # created_at is immutable (migration 041) so it is *recorded* in the past;
    # expires_at stays writable, and moving it to an hour ago still satisfies
    # expires_at >= created_at. Creating it already-expired would instead fail at
    # the approve step, which is not what this test is about.
    created = (datetime.now(UTC) - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
    expired = (datetime.now(UTC) - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
    still_valid = (datetime.now(UTC) + timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
    action_id, decision_id, approval_id = _escalated(
        conn, created_at=created, expires_at=still_valid,
    )
    with conn:
        conn.execute(
            "UPDATE escalations SET expires_at = ? WHERE escalation_id = ?",
            (expired, approval_id),
        )
    from voscus.approvals.authorization import (  # noqa: PLC0415
        ApprovalExpiredForAuthorizationError,
    )
    from voscus.db.errors import ApprovalExpiredError  # noqa: PLC0415

    with pytest.raises((ApprovalExpiredError, ApprovalExpiredForAuthorizationError)):
        _consume(conn, (action_id, decision_id, approval_id),
                 active_policy_version=_POLICY)
    row = conn.execute(
        "SELECT authorization_consumed_at FROM escalations WHERE escalation_id = ?",
        (approval_id,),
    ).fetchone()
    assert row[0] is None, "an expired approval must never be spent"
