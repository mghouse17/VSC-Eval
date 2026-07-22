"""Relationship and authorization-chain tests (Phase 1 brief Parts 7.2 and
7.4) for the canonical domain model."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from tests.factories_domain_model import (
    make_approval,
    make_canonical_action,
    make_decision,
    make_escalate_decision,
    make_execution,
    make_project,
    make_run,
    make_session,
)
from voscus.domain_model.common import ExecutionAuthorizationError, RelationshipError
from voscus.domain_model.enums import ApprovalStatus, AuthorizationDisposition, DecisionOutcome
from voscus.domain_model.relationships import (
    assert_execution_authorized,
    authorization_disposition,
    validate_action_in_run,
    validate_approval_matches_decision,
    validate_decision_matches_action,
    validate_run_in_session,
    validate_session_in_project,
)

NOW = datetime(2026, 7, 22, 12, 0, tzinfo=UTC)


# --- 7.2 Relationship tests -------------------------------------------------


def test_valid_project_session_relationship():
    project = make_project()
    session = make_session(project_id=project.project_id)
    validate_session_in_project(session, project_id=project.project_id)  # no raise


def test_valid_session_run_relationship():
    project = make_project()
    session = make_session(project_id=project.project_id)
    run = make_run(project_id=project.project_id, session_id=session.session_id)
    validate_run_in_session(run, session=session)  # no raise


def test_valid_run_action_relationship():
    project = make_project()
    session = make_session(project_id=project.project_id)
    run = make_run(project_id=project.project_id, session_id=session.session_id)
    action = make_canonical_action(project_id=project.project_id, session_id=session.session_id, run_id=run.run_id)
    validate_action_in_run(action, run=run)  # no raise


def test_decision_matches_action():
    project = make_project()
    action = make_canonical_action(project_id=project.project_id)
    decision = make_decision(action_id=action.action_id, project_id=project.project_id)
    validate_decision_matches_action(decision, action=action)  # no raise


def test_approval_matches_decision():
    decision = make_escalate_decision()
    approval = make_approval(decision_id=decision.decision_id, action_id=decision.action_id)
    validate_approval_matches_decision(approval, decision=decision)  # no raise


def test_rejects_cross_project_reference():
    project_a = make_project()
    project_b = make_project()
    session = make_session(project_id=project_a.project_id)
    with pytest.raises(RelationshipError):
        validate_session_in_project(session, project_id=project_b.project_id)


def test_rejects_cross_session_reference():
    project = make_project()
    session_a = make_session(project_id=project.project_id)
    session_b = make_session(project_id=project.project_id)
    run = make_run(project_id=project.project_id, session_id=session_a.session_id)
    with pytest.raises(RelationshipError):
        validate_run_in_session(run, session=session_b)


def test_rejects_cross_run_reference():
    project = make_project()
    session = make_session(project_id=project.project_id)
    run_a = make_run(project_id=project.project_id, session_id=session.session_id)
    run_b = make_run(project_id=project.project_id, session_id=session.session_id)
    action = make_canonical_action(project_id=project.project_id, session_id=session.session_id, run_id=run_a.run_id)
    with pytest.raises(RelationshipError):
        validate_action_in_run(action, run=run_b)


def test_run_project_session_project_mismatch_rejected():
    project_a = make_project()
    project_b = make_project()
    session = make_session(project_id=project_a.project_id)
    run = make_run(project_id=project_b.project_id, session_id=session.session_id)
    with pytest.raises(RelationshipError):
        validate_run_in_session(run, session=session)


def test_decision_action_id_mismatch_rejected():
    action = make_canonical_action()
    decision = make_decision()  # references a different, freshly-generated action_id
    with pytest.raises(RelationshipError):
        validate_decision_matches_action(decision, action=action)


def test_decision_project_mismatch_rejected():
    project_a = make_project()
    project_b = make_project()
    action = make_canonical_action(project_id=project_a.project_id)
    decision = make_decision(action_id=action.action_id, project_id=project_b.project_id)
    with pytest.raises(RelationshipError):
        validate_decision_matches_action(decision, action=action)


def test_approval_decision_id_mismatch_rejected():
    decision = make_escalate_decision()
    approval = make_approval()  # references a different, freshly-generated decision
    with pytest.raises(RelationshipError):
        validate_approval_matches_decision(approval, decision=decision)


def test_approval_action_id_mismatch_rejected():
    decision = make_escalate_decision()
    other_action = make_canonical_action()
    approval = make_approval(decision_id=decision.decision_id, action_id=other_action.action_id)
    with pytest.raises(RelationshipError):
        validate_approval_matches_decision(approval, decision=decision)


# --- 7.4 Authorization-chain tests ------------------------------------------


def test_allow_permits_execution_without_approval():
    decision = make_decision(outcome=DecisionOutcome.ALLOW, requires_approval=False)
    assert_execution_authorized(decision=decision, approval=None, now=NOW)  # no raise


def test_warn_permits_execution_without_approval():
    decision = make_decision(outcome=DecisionOutcome.WARN, risk_score=0.6, risk_level="medium", requires_approval=False)
    assert_execution_authorized(decision=decision, approval=None, now=NOW)  # no raise


def test_block_prevents_execution():
    decision = make_decision(outcome=DecisionOutcome.BLOCK, requires_approval=False)
    with pytest.raises(ExecutionAuthorizationError):
        assert_execution_authorized(decision=decision, approval=None, now=NOW)
    # Even with a (nonsensical) approval present, BLOCK is never authorized.
    approval = make_approval(
        decision_id=decision.decision_id, action_id=decision.action_id,
        status=ApprovalStatus.APPROVED, review_outcome="approved", responded_at=NOW,
    )
    with pytest.raises(ExecutionAuthorizationError):
        assert_execution_authorized(decision=decision, approval=approval, now=NOW)


def test_escalate_prevents_execution_without_approval():
    decision = make_escalate_decision()
    with pytest.raises(ExecutionAuthorizationError):
        assert_execution_authorized(decision=decision, approval=None, now=NOW)


def test_escalate_permits_execution_with_active_approval():
    decision = make_escalate_decision()
    approval = make_approval(
        decision_id=decision.decision_id, action_id=decision.action_id,
        status=ApprovalStatus.APPROVED, review_outcome="approved", responded_at=NOW,
    )
    assert_execution_authorized(decision=decision, approval=approval, now=NOW)  # no raise


def test_rejected_approval_prevents_execution():
    decision = make_escalate_decision()
    approval = make_approval(
        decision_id=decision.decision_id, action_id=decision.action_id,
        status=ApprovalStatus.REJECTED, review_outcome="rejected", responded_at=NOW,
    )
    with pytest.raises(ExecutionAuthorizationError):
        assert_execution_authorized(decision=decision, approval=approval, now=NOW)


def test_pending_approval_prevents_execution():
    decision = make_escalate_decision()
    approval = make_approval(decision_id=decision.decision_id, action_id=decision.action_id, status=ApprovalStatus.PENDING)
    with pytest.raises(ExecutionAuthorizationError):
        assert_execution_authorized(decision=decision, approval=approval, now=NOW)


def test_cancelled_approval_prevents_execution():
    decision = make_escalate_decision()
    approval = make_approval(decision_id=decision.decision_id, action_id=decision.action_id, status=ApprovalStatus.CANCELLED)
    with pytest.raises(ExecutionAuthorizationError):
        assert_execution_authorized(decision=decision, approval=approval, now=NOW)


def test_expired_approval_prevents_execution():
    decision = make_escalate_decision()
    approval = make_approval(
        decision_id=decision.decision_id, action_id=decision.action_id,
        status=ApprovalStatus.APPROVED, review_outcome="approved",
        requested_at=NOW - timedelta(hours=2), responded_at=NOW - timedelta(hours=1),
        expires_at=NOW - timedelta(minutes=1),
    )
    with pytest.raises(ExecutionAuthorizationError):
        assert_execution_authorized(decision=decision, approval=approval, now=NOW)


def test_approval_still_valid_before_expiry():
    decision = make_escalate_decision()
    approval = make_approval(
        decision_id=decision.decision_id, action_id=decision.action_id,
        status=ApprovalStatus.APPROVED, review_outcome="approved", responded_at=NOW,
        expires_at=NOW + timedelta(hours=1),
    )
    assert_execution_authorized(decision=decision, approval=approval, now=NOW)  # no raise


def test_approval_for_different_decision_prevents_execution():
    decision = make_escalate_decision()
    other_decision = make_escalate_decision()
    approval = make_approval(
        decision_id=other_decision.decision_id, action_id=other_decision.action_id,
        status=ApprovalStatus.APPROVED, review_outcome="approved", responded_at=NOW,
    )
    with pytest.raises(ExecutionAuthorizationError):
        assert_execution_authorized(decision=decision, approval=approval, now=NOW)


def test_approval_for_superseded_action_prevents_execution():
    # Simulate: the Action was superseded (a new Action/Decision pair was
    # created), but an Approval that authorized the OLD action/decision is
    # presented against the NEW decision.
    original_action = make_canonical_action()
    original_decision = make_escalate_decision(action_id=original_action.action_id)
    approval = make_approval(
        decision_id=original_decision.decision_id, action_id=original_action.action_id,
        status=ApprovalStatus.APPROVED, review_outcome="approved", responded_at=NOW,
    )

    superseding_action = make_canonical_action()  # new action_id: semantic change
    superseding_decision = make_escalate_decision(action_id=superseding_action.action_id)

    with pytest.raises(ExecutionAuthorizationError):
        assert_execution_authorized(decision=superseding_decision, approval=approval, now=NOW)


def test_authorize_execution_then_construct_execution_record():
    decision = make_escalate_decision()
    approval = make_approval(
        decision_id=decision.decision_id, action_id=decision.action_id,
        status=ApprovalStatus.APPROVED, review_outcome="approved", responded_at=NOW,
    )
    assert_execution_authorized(decision=decision, approval=approval, now=NOW)
    execution = make_execution(
        action_id=decision.action_id, decision_id=decision.decision_id,
        approval_id=approval.approval_id, status="succeeded",
        started_at=NOW, completed_at=NOW,
    )
    assert execution.approval_id == approval.approval_id


# --- Authorization disposition mapping --------------------------------------


def test_authorization_disposition_mapping():
    assert authorization_disposition(make_decision(outcome=DecisionOutcome.ALLOW)) is AuthorizationDisposition.ALLOW
    assert authorization_disposition(
        make_decision(outcome=DecisionOutcome.WARN, risk_score=0.6, risk_level="medium")
    ) is AuthorizationDisposition.ALLOW
    assert authorization_disposition(make_escalate_decision()) is AuthorizationDisposition.ESCALATE
    assert authorization_disposition(make_decision(outcome=DecisionOutcome.BLOCK)) is AuthorizationDisposition.DENY


def test_allow_disposition_must_not_carry_an_approval():
    # An ALLOW execution must NOT be accompanied by an Approval.
    decision = make_decision(outcome=DecisionOutcome.ALLOW)
    approval = make_approval(
        decision_id=decision.decision_id, action_id=decision.action_id,
        status=ApprovalStatus.APPROVED, review_outcome="approved", responded_at=NOW,
    )
    with pytest.raises(ExecutionAuthorizationError):
        assert_execution_authorized(decision=decision, approval=approval, now=NOW)
