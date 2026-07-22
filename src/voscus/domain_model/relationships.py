"""Cross-object relationship, hierarchy, and authorization-chain validators
for the Phase 1 canonical domain model.

These functions are pure (no I/O, no wall-clock reads except where a `now`
is explicitly passed in) so they can be exercised directly in tests without
a database. They encode the invariants listed in docs/domain-model.md
"Lifecycle and Invariant Rules" (numbered 1-20 in the Phase 1 brief).
"""

from __future__ import annotations

from datetime import datetime

from voscus.domain_model.action import Action
from voscus.domain_model.approval import Approval
from voscus.domain_model.common import ExecutionAuthorizationError, RelationshipError
from voscus.domain_model.decision import Decision
from voscus.domain_model.enums import ApprovalStatus, AuthorizationDisposition, DecisionOutcome
from voscus.domain_model.run import Run
from voscus.domain_model.session import Session

__all__ = [
    "validate_session_in_project",
    "validate_run_in_session",
    "validate_action_in_run",
    "validate_decision_matches_action",
    "validate_approval_matches_decision",
    "authorization_disposition",
    "assert_execution_authorized",
]

# The frozen 4-valued engine outcome -> 3-valued execution disposition mapping.
# WARN executes automatically (its warnings/reason codes/evidence stay attached
# to the immutable Decision + audit trail); BLOCK becomes DENY. This is the ONLY
# place the mapping is defined.
_OUTCOME_TO_DISPOSITION: dict[DecisionOutcome, AuthorizationDisposition] = {
    DecisionOutcome.ALLOW: AuthorizationDisposition.ALLOW,
    DecisionOutcome.WARN: AuthorizationDisposition.ALLOW,
    DecisionOutcome.ESCALATE: AuthorizationDisposition.ESCALATE,
    DecisionOutcome.BLOCK: AuthorizationDisposition.DENY,
}


def authorization_disposition(decision: Decision) -> AuthorizationDisposition:
    """Derive the execution AuthorizationDisposition from a Decision's engine
    outcome. Deterministic; the execution layer consumes only this, never the
    four-valued engine vocabulary directly."""
    try:
        return _OUTCOME_TO_DISPOSITION[decision.outcome]
    except KeyError as exc:  # pragma: no cover - defensive; DecisionOutcome is closed
        raise ExecutionAuthorizationError(
            f"Unrecognized decision outcome {decision.outcome!r}"
        ) from exc


def validate_session_in_project(session: Session, *, project_id: str) -> None:
    """Invariant 1: a Session must belong to the given Project."""
    if session.project_id != project_id:
        raise RelationshipError(
            f"Session {session.session_id!r} belongs to project {session.project_id!r}, "
            f"not {project_id!r}"
        )


def validate_run_in_session(run: Run, *, session: Session) -> None:
    """Invariant 2 (half): a Run must belong to the same Project and Session."""
    if run.session_id != session.session_id:
        raise RelationshipError(
            f"Run {run.run_id!r} belongs to session {run.session_id!r}, not {session.session_id!r}"
        )
    if run.project_id != session.project_id:
        raise RelationshipError(
            f"Run {run.run_id!r} belongs to project {run.project_id!r}, "
            f"not session {session.session_id!r}'s project {session.project_id!r}"
        )


def validate_action_in_run(action: Action, *, run: Run) -> None:
    """Invariant 2 (half): an Action must belong to the same Project, Session,
    and Run as its parent Run."""
    if action.run_id != run.run_id:
        raise RelationshipError(
            f"Action {action.action_id!r} belongs to run {action.run_id!r}, not {run.run_id!r}"
        )
    if action.session_id != run.session_id:
        raise RelationshipError(
            f"Action {action.action_id!r} belongs to session {action.session_id!r}, "
            f"not run {run.run_id!r}'s session {run.session_id!r}"
        )
    if action.project_id != run.project_id:
        raise RelationshipError(
            f"Action {action.action_id!r} belongs to project {action.project_id!r}, "
            f"not run {run.run_id!r}'s project {run.project_id!r}"
        )


def validate_decision_matches_action(decision: Decision, *, action: Action) -> None:
    """Invariant 3: a Decision must reference the same Project, Session, and
    Run as its Action, and must reference that exact action_id."""
    if decision.action_id != action.action_id:
        raise RelationshipError(
            f"Decision {decision.decision_id!r} references action {decision.action_id!r}, "
            f"not {action.action_id!r}"
        )
    for attr in ("project_id", "session_id", "run_id"):
        if getattr(decision, attr) != getattr(action, attr):
            raise RelationshipError(
                f"Decision {decision.decision_id!r}.{attr} ({getattr(decision, attr)!r}) does not "
                f"match Action {action.action_id!r}.{attr} ({getattr(action, attr)!r})"
            )


def validate_approval_matches_decision(approval: Approval, *, decision: Decision) -> None:
    """Invariant 4 & 6: an Approval must reference an existing Decision and
    must not authorize a different Action than its Decision references."""
    if approval.decision_id != decision.decision_id:
        raise RelationshipError(
            f"Approval {approval.approval_id!r} references decision {approval.decision_id!r}, "
            f"not {decision.decision_id!r}"
        )
    if approval.action_id != decision.action_id:
        raise RelationshipError(
            f"Approval {approval.approval_id!r} references action {approval.action_id!r}, "
            f"which does not match decision {decision.decision_id!r}'s "
            f"action {decision.action_id!r}"
        )


def assert_execution_authorized(
    *,
    decision: Decision,
    approval: Approval | None,
    now: datetime,
) -> None:
    """Raise ExecutionAuthorizationError unless (decision, approval) together
    authorize an Execution, by AuthorizationDisposition:

      DENY (BLOCK)      -> never authorized.
      ALLOW (ALLOW/WARN) -> authorized WITHOUT an Approval; an approval must NOT
                           be present (an ALLOW execution must not carry one).
      ESCALATE          -> authorized only with a matching, APPROVED, unexpired
                           Approval referencing the same action + decision.

    `approval` is the Approval loaded from the Execution's approval_id (None when
    the execution carries no approval). `now` is caller-supplied (never read from
    the wall clock internally) so expiry checks are deterministic and testable.
    """
    disposition = authorization_disposition(decision)

    if disposition == AuthorizationDisposition.DENY:
        raise ExecutionAuthorizationError(
            f"Decision {decision.decision_id!r} disposition is DENY; "
            "the action cannot be executed"
        )

    if disposition == AuthorizationDisposition.ALLOW:
        if approval is not None:
            raise ExecutionAuthorizationError(
                f"Decision {decision.decision_id!r} disposition is ALLOW; the execution must "
                f"not carry an Approval (got {approval.approval_id!r})"
            )
        return

    # ESCALATE
    if approval is None:
        raise ExecutionAuthorizationError(
            f"Decision {decision.decision_id!r} disposition is ESCALATE; "
            "execution requires an approved Approval"
        )
    if approval.decision_id != decision.decision_id:
        raise ExecutionAuthorizationError(
            f"Approval {approval.approval_id!r} authorizes decision {approval.decision_id!r}, "
            f"not {decision.decision_id!r}"
        )
    if approval.action_id != decision.action_id:
        raise ExecutionAuthorizationError(
            f"Approval {approval.approval_id!r} authorizes action {approval.action_id!r}, "
            f"not decision {decision.decision_id!r}'s action {decision.action_id!r} "
            "(the Action may have been superseded)"
        )
    if approval.status != ApprovalStatus.APPROVED:
        raise ExecutionAuthorizationError(
            f"Approval {approval.approval_id!r} has status {approval.status.value!r}, "
            "which does not authorize execution"
        )
    if approval.is_expired_as_of(now):
        raise ExecutionAuthorizationError(f"Approval {approval.approval_id!r} has expired")
