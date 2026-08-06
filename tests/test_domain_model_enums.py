"""Tests for the centralized enum module (Part 6.2): confirms Phase 0 enums
are re-exported unchanged (not redefined with a diverging member set) and
that every new Phase 1 enum's vocabulary matches what docs/domain-model.md
§4 documents."""

from __future__ import annotations

from voscus.domain_model import enums as dm_enums
from voscus.engine import types as engine_types


def test_action_type_is_the_same_object_as_the_engine_enum():
    assert dm_enums.ActionType is engine_types.ActionType


def test_execution_scope_is_the_same_object_as_the_engine_enum():
    assert dm_enums.ExecutionScope is engine_types.ExecutionScope


def test_reversibility_difficulty_is_the_same_object_as_the_engine_enum():
    assert dm_enums.ReversibilityDifficulty is engine_types.ReversibilityDifficulty


def test_decision_outcome_is_the_same_object_as_the_engine_final_decision():
    assert dm_enums.DecisionOutcome is engine_types.FinalDecision


def test_actor_type_matches_audit_log_actor_type_vocabulary():
    # voscus.db.store._VALID_ACTOR_TYPE = {"agent", "human", "system", "admin"}
    assert {m.value for m in dm_enums.ActorType} == {"agent", "human", "system", "admin"}


def test_project_status_vocabulary():
    assert {m.value for m in dm_enums.ProjectStatus} == {"active", "archived"}


def test_session_status_vocabulary():
    assert {m.value for m in dm_enums.SessionStatus} == {
        "pending", "active", "completed", "failed", "cancelled", "expired",
    }


def test_run_status_vocabulary():
    assert {m.value for m in dm_enums.RunStatus} == {
        "pending", "running", "succeeded", "failed", "cancelled", "timed_out",
    }


def test_approval_status_vocabulary_extends_phase0_escalations_status():
    # Phase 0 escalations.status CHECK: pending/approved/rejected/cancelled.
    phase0 = {"pending", "approved", "rejected", "cancelled"}
    current = {m.value for m in dm_enums.ApprovalStatus}
    assert phase0 <= current
    assert current - phase0 == {"expired"}


def test_execution_status_vocabulary():
    assert {m.value for m in dm_enums.ExecutionStatus} == {
        "pending", "authorized", "executing", "succeeded", "failed",
        "cancelled", "timed_out", "unknown",
    }


def test_execution_terminal_reconcilable_retryable_sets():
    S = dm_enums.ExecutionStatus
    assert dm_enums.TERMINAL_EXECUTION_STATUSES == {S.SUCCEEDED, S.FAILED, S.CANCELLED}
    assert dm_enums.RECONCILABLE_EXECUTION_STATUSES == {S.TIMED_OUT, S.UNKNOWN}
    assert dm_enums.RETRYABLE_EXECUTION_STATUSES == {S.FAILED, S.CANCELLED}
    # Terminal, reconcilable, and retryable are the guarantees the state machine
    # depends on: TIMED_OUT/UNKNOWN are NOT terminal (reconcile first) and NOT
    # retryable; SUCCEEDED is never retryable.
    assert not (dm_enums.TERMINAL_EXECUTION_STATUSES & dm_enums.RECONCILABLE_EXECUTION_STATUSES)
    assert S.SUCCEEDED not in dm_enums.RETRYABLE_EXECUTION_STATUSES


def test_authorization_disposition_vocabulary():
    assert {m.value for m in dm_enums.AuthorizationDisposition} == {"ALLOW", "ESCALATE", "DENY"}


def test_decision_outcome_vocabulary_is_four_valued_not_the_brief_suggested_three():
    # See docs/domain-model.md §11 "Decision vocabulary" for the justification.
    assert {m.value for m in dm_enums.DecisionOutcome} == {"ALLOW", "WARN", "ESCALATE", "BLOCK"}
    assert "DENY" not in {m.value for m in dm_enums.DecisionOutcome}


def test_terminal_status_sets_are_subsets_of_their_full_enum():
    assert dm_enums.TERMINAL_RUN_STATUSES <= set(dm_enums.RunStatus)
    assert dm_enums.TERMINAL_APPROVAL_STATUSES <= set(dm_enums.ApprovalStatus)
    assert dm_enums.TERMINAL_EXECUTION_STATUSES <= set(dm_enums.ExecutionStatus)
    assert dm_enums.TERMINAL_SESSION_STATUSES <= set(dm_enums.SessionStatus)


def test_pending_is_never_terminal():
    assert dm_enums.RunStatus.PENDING not in dm_enums.TERMINAL_RUN_STATUSES
    assert dm_enums.ApprovalStatus.PENDING not in dm_enums.TERMINAL_APPROVAL_STATUSES
    assert dm_enums.ExecutionStatus.PENDING not in dm_enums.TERMINAL_EXECUTION_STATUSES
    assert dm_enums.SessionStatus.PENDING not in dm_enums.TERMINAL_SESSION_STATUSES
    assert dm_enums.SessionStatus.ACTIVE not in dm_enums.TERMINAL_SESSION_STATUSES
