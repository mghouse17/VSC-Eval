"""Model validation tests for the canonical Approval."""

from __future__ import annotations

import pytest

from tests.factories_domain_model import make_approval, make_escalate_decision
from voscus.domain_model.approval import Approval, ApprovalRecordValidationError


def test_minimum_valid_record():
    a = make_approval()
    assert a.status.value == "pending"
    assert a.review_outcome is None


def test_full_valid_record():
    a = make_approval(
        status="approved", review_outcome="approved", reviewer="alice", reason="looks fine",
        responded_at="2026-07-22T12:05:00+00:00", conditions={"max_amount": 1000}, metadata={"m": 1},
    )
    assert a.reviewer == "alice"


def test_missing_required_field():
    with pytest.raises(TypeError):
        Approval(action_id="x")


@pytest.mark.parametrize("bad_id", ["", "not-a-uuid", 123])
def test_invalid_identifier_rejected(bad_id):
    with pytest.raises(ApprovalRecordValidationError):
        make_approval(decision_id=bad_id)


def test_invalid_status_enum_rejected():
    with pytest.raises(ApprovalRecordValidationError):
        make_approval(status="not-a-status")


def test_invalid_timestamp_rejected():
    with pytest.raises(ApprovalRecordValidationError):
        make_approval(requested_at="not-a-timestamp")


def test_unexpected_field_rejected_in_from_dict():
    data = make_approval().to_dict()
    data["unexpected_field"] = "boom"
    with pytest.raises(ApprovalRecordValidationError):
        Approval.from_dict(data)


def test_invalid_metadata_rejected():
    with pytest.raises(ApprovalRecordValidationError):
        make_approval(metadata="not-a-dict")


def test_serialization_round_trip():
    a = make_approval(status="rejected", review_outcome="rejected", responded_at="2026-07-22T12:05:00+00:00")
    restored = Approval.from_dict(a.to_dict())
    assert restored.to_dict() == a.to_dict()


def test_schema_version_mismatch_rejected():
    with pytest.raises(ApprovalRecordValidationError):
        make_approval(schema_version="0.0.1")


# --- Approval-specific invariants -----------------------------------------


def test_review_outcome_must_match_status_when_terminal_by_response():
    with pytest.raises(ApprovalRecordValidationError):
        make_approval(status="approved", review_outcome="rejected", responded_at="2026-07-22T12:05:00+00:00")


def test_review_outcome_must_be_none_when_not_response_status():
    with pytest.raises(ApprovalRecordValidationError):
        make_approval(status="pending", review_outcome="approved")


def test_responded_at_required_when_approved():
    with pytest.raises(ApprovalRecordValidationError):
        make_approval(status="approved", review_outcome="approved", responded_at=None)


def test_responded_at_forbidden_while_pending():
    with pytest.raises(ApprovalRecordValidationError):
        make_approval(status="pending", responded_at="2026-07-22T12:05:00+00:00")


def test_responded_at_before_requested_at_rejected():
    with pytest.raises(ApprovalRecordValidationError):
        make_approval(
            status="approved", review_outcome="approved",
            requested_at="2026-07-22T12:10:00+00:00", responded_at="2026-07-22T12:00:00+00:00",
        )


def test_expires_at_before_requested_at_rejected():
    with pytest.raises(ApprovalRecordValidationError):
        make_approval(requested_at="2026-07-22T12:10:00+00:00", expires_at="2026-07-22T12:00:00+00:00")


def test_may_only_approve_once_at_the_model_level_is_a_status_transition():
    # The dataclass itself is a snapshot, not a state machine: constructing a
    # new Approval instance for a terminal status is always legal at this
    # layer. The "approve exactly once" invariant is enforced by the
    # database layer (voscus.db.store.resolve_escalation's conditional
    # UPDATE ... WHERE status='pending') — see docs/domain-model.md §15.4.
    approved = make_approval(status="approved", review_outcome="approved", responded_at="2026-07-22T12:05:00+00:00")
    assert approved.is_terminal is True


def test_is_expired_as_of():
    from datetime import datetime, timedelta, timezone

    now = datetime(2026, 7, 22, 13, 0, tzinfo=timezone.utc)
    a = make_approval(expires_at=now - timedelta(minutes=1))
    assert a.is_expired_as_of(now) is True
    b = make_approval(expires_at=now + timedelta(minutes=1))
    assert b.is_expired_as_of(now) is False
    c = make_approval(expires_at=None)
    assert c.is_expired_as_of(now) is False


def test_approval_references_a_real_decision_via_factory():
    decision = make_escalate_decision()
    approval = make_approval(decision_id=decision.decision_id, action_id=decision.action_id)
    assert approval.decision_id == decision.decision_id
    assert approval.action_id == decision.action_id
