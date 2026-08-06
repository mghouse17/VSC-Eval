"""Lifecycle / state-transition tests (Phase 1 brief Part 7.3).

Each test below corresponds directly to a row in docs/domain-model.md §15's
state-transition tables. Object-level validation tests
(tests/test_domain_model_*.py) already cover many of these as a side
effect of field-invariant testing; this file is the single place that
walks the transition tables explicitly, for direct traceability.
"""

from __future__ import annotations

import pytest

from tests.factories_domain_model import make_approval, make_execution, make_project, make_run, make_session
from voscus.domain_model.approval import ApprovalRecordValidationError
from voscus.domain_model.execution import ExecutionValidationError
from voscus.domain_model.project import ProjectValidationError
from voscus.domain_model.run import RunValidationError
from voscus.domain_model.session import SessionValidationError

# --- 15.1 Project: active -> archived (one-way; no transition modeled back) --


def test_project_active_to_archived_permitted():
    p = make_project(status="active")
    archived = make_project(status="archived")
    assert p.status.value == "active"
    assert archived.status.value == "archived"


# --- 15.2 Session: active -> completed | failed | cancelled | expired; no reopen -


@pytest.mark.parametrize("terminal_status", ["completed", "cancelled", "expired"])
def test_session_active_to_terminal_permitted(terminal_status):
    s = make_session(status=terminal_status, ended_at="2026-07-22T13:00:00+00:00")
    assert s.status.value == terminal_status


def test_session_active_to_failed_requires_failure_reason():
    s = make_session(
        status="failed", ended_at="2026-07-22T13:00:00+00:00",
        failure_summary="agent crashed",
    )
    assert s.status.value == "failed"


def test_session_terminal_without_ended_at_forbidden():
    with pytest.raises(SessionValidationError):
        make_session(status="completed", ended_at=None)


def test_session_active_with_ended_at_forbidden():
    # "reopening" a session with ended_at already set while claiming active
    # is exactly the forbidden transition — active must never coexist with
    # a recorded end time.
    with pytest.raises(SessionValidationError):
        make_session(status="active", ended_at="2026-07-22T13:00:00+00:00")


# --- 15.3 Run: pending -> running -> {succeeded, failed, cancelled, timed_out}


@pytest.mark.parametrize("terminal_status", ["succeeded", "cancelled", "timed_out"])
def test_run_terminal_transition_permitted(terminal_status):
    r = make_run(status=terminal_status, completed_at="2026-07-22T13:00:00+00:00")
    assert r.status.value == terminal_status


def test_run_failed_transition_requires_failure_info():
    r = make_run(status="failed", completed_at="2026-07-22T13:00:00+00:00", failure_code="timeout")
    assert r.status.value == "failed"


def test_run_pending_to_terminal_without_completed_at_forbidden():
    with pytest.raises(RunValidationError):
        make_run(status="succeeded", completed_at=None)


def test_run_running_with_completed_at_forbidden():
    with pytest.raises(RunValidationError):
        make_run(status="running", completed_at="2026-07-22T13:00:00+00:00")


# --- 15.4 Approval: pending -> {approved, rejected, expired, cancelled} ------


@pytest.mark.parametrize(
    "status,review_outcome,needs_responded_at",
    [
        ("approved", "approved", True),
        ("rejected", "rejected", True),
        ("expired", None, False),
        ("cancelled", None, False),
    ],
)
def test_approval_pending_to_terminal_permitted(status, review_outcome, needs_responded_at):
    kwargs = {"status": status, "review_outcome": review_outcome}
    if needs_responded_at:
        kwargs["responded_at"] = "2026-07-22T13:00:00+00:00"
    a = make_approval(**kwargs)
    assert a.status.value == status


def test_approval_approved_without_responded_at_forbidden():
    with pytest.raises(ApprovalRecordValidationError):
        make_approval(status="approved", review_outcome="approved", responded_at=None)


def test_approval_pending_with_responded_at_forbidden():
    with pytest.raises(ApprovalRecordValidationError):
        make_approval(status="pending", responded_at="2026-07-22T13:00:00+00:00")


def test_approval_double_resolve_is_a_database_layer_invariant():
    """The dataclass models a snapshot; "resolve exactly once" is enforced
    by voscus.db.store.resolve_escalation's conditional UPDATE (unchanged
    Phase 0 behavior — see tests/test_db_service.py /
    test_cli_approvals.py for the existing coverage of that exact
    invariant). Constructing two independent Approval snapshots with
    different terminal statuses is legal at the dataclass level; it is the
    write path, not the schema, that prevents a real double-resolve."""
    approved = make_approval(status="approved", review_outcome="approved", responded_at="2026-07-22T13:00:00+00:00")
    rejected = make_approval(status="rejected", review_outcome="rejected", responded_at="2026-07-22T13:05:00+00:00")
    assert approved.status.value != rejected.status.value


# --- 15.5 Execution: PENDING -> AUTHORIZED -> EXECUTING -> terminal, with
#         TIMED_OUT/UNKNOWN reconciliation. See docs/execution-state-machine.md.
# The Execution dataclass validates a single record's shape; the allowed
# transitions themselves are covered by test_execution_transitions.py, and the
# service that enforces them by test_execution_service.py.

_T = "2026-07-22T13:00:00+00:00"


@pytest.mark.parametrize("terminal_status", ["succeeded", "failed", "cancelled"])
def test_execution_terminal_states_require_completed_at(terminal_status):
    extra = {"completed_at": _T}
    if terminal_status == "failed":
        extra["failure_code"] = "connector_error"
    if terminal_status == "cancelled":
        extra.update(cancelled_at=_T, cancellation_reason="stopped")
    e = make_execution(status=terminal_status, **extra)
    assert e.status.value == terminal_status
    with pytest.raises(ExecutionValidationError):
        make_execution(status=terminal_status, **{**extra, "completed_at": None})


def test_execution_reconciliation_states_are_not_terminal():
    # TIMED_OUT/UNKNOWN carry their own timestamps and must NOT carry completed_at.
    to = make_execution(status="timed_out", timed_out_at=_T)
    un = make_execution(status="unknown", unknown_at=_T)
    assert to.completed_at is None and un.completed_at is None
    with pytest.raises(ExecutionValidationError):
        make_execution(status="timed_out", timed_out_at=_T, completed_at=_T)


def test_execution_executing_forbids_completed_at():
    with pytest.raises(ExecutionValidationError):
        make_execution(status="executing", started_at=_T, completed_at=_T)


def test_execution_reattempt_creates_a_new_execution_record():
    """A retry is a NEW Execution record, never a reset of the previous one."""
    first = make_execution(status="failed", completed_at=_T, failure_code="timeout")
    retry = make_execution(
        action_id=first.action_id, decision_id=first.decision_id,
        retry_of_execution_id=first.execution_id, attempt_number=2,
    )
    assert retry.execution_id != first.execution_id
    assert retry.retry_of_execution_id == first.execution_id
    assert retry.attempt_number == 2
    # The original record is untouched (frozen dataclass).
    assert first.status.value == "failed"


# --- 15.6 Decision: immutable, no lifecycle ----------------------------------


def test_decision_is_frozen_and_has_no_status_field():
    from dataclasses import fields

    from tests.factories_domain_model import make_escalate_decision
    from voscus.domain_model.decision import Decision

    field_names = {f.name for f in fields(Decision)}
    assert "status" not in field_names

    decision = make_escalate_decision()
    with pytest.raises(AttributeError):
        decision.outcome = "ALLOW"  # frozen dataclass: any attribute set raises
