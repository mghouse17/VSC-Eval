"""Voscus Phase 1 canonical domain model.

Frozen, versioned (schema_version) definitions for the seven core governance
objects: Project, Session, Run, Action, Decision, Approval, Execution. See
docs/domain-model.md for field tables, relationships, lifecycle rules, and
the schema-freeze policy.

This package does not modify or replace the Phase 0 deterministic engine
(``voscus.engine``) or its persistence layer (``voscus.db``). It defines a
strictly additive envelope layer on top of them, with explicit, tested
conversions (see ``voscus.domain_model.action.Action.to_engine_action`` /
``from_engine_action`` and ``voscus.domain_model.decision.Decision.
from_evaluation``).
"""

from voscus.domain_model.action import (
    Action,
    ActionEnvelopeValidationError,
    ActorRef,
    TargetRef,
)
from voscus.domain_model.approval import Approval, ApprovalRecordValidationError
from voscus.domain_model.common import (
    CURRENT_SCHEMA_VERSION,
    SUPPORTED_SCHEMA_VERSIONS,
    DomainModelError,
    ExecutionAuthorizationError,
    ExecutionTransitionError,
    LifecycleError,
    RelationshipError,
    compute_request_fingerprint,
    new_id,
    validate_request_id,
)
from voscus.domain_model.decision import Decision, DecisionValidationError, risk_level_for_score
from voscus.domain_model.enums import (
    ActionOrigin,
    ActionType,
    ActorType,
    ApprovalStatus,
    AuthorizationDisposition,
    DecisionOutcome,
    ExecutionScope,
    ExecutionStatus,
    ProjectStatus,
    ReversibilityDifficulty,
    RunStatus,
    SessionStatus,
    RECONCILABLE_EXECUTION_STATUSES,
    RETRYABLE_EXECUTION_STATUSES,
    TERMINAL_APPROVAL_STATUSES,
    TERMINAL_EXECUTION_STATUSES,
    TERMINAL_RUN_STATUSES,
)
from voscus.domain_model.execution import (
    Execution,
    ExecutionValidationError,
    reject_server_owned_execution_fields,
)
from voscus.domain_model.execution_transitions import (
    ALLOWED_EXECUTION_TRANSITIONS,
    is_allowed_transition,
    validate_transition,
)
from voscus.domain_model.project import Project, ProjectValidationError
from voscus.domain_model.relationships import (
    assert_execution_authorized,
    authorization_disposition,
    validate_action_in_run,
    validate_approval_matches_decision,
    validate_decision_matches_action,
    validate_run_in_session,
    validate_session_in_project,
)
from voscus.domain_model.run import Run, RunValidationError
from voscus.domain_model.session import Session, SessionValidationError

__all__ = [
    "CURRENT_SCHEMA_VERSION",
    "SUPPORTED_SCHEMA_VERSIONS",
    "DomainModelError",
    "RelationshipError",
    "LifecycleError",
    "ExecutionAuthorizationError",
    "ExecutionTransitionError",
    "new_id",
    "validate_request_id",
    "compute_request_fingerprint",
    # enums
    "ActionType",
    "ActionOrigin",
    "ActorType",
    "ApprovalStatus",
    "AuthorizationDisposition",
    "DecisionOutcome",
    "ExecutionScope",
    "ExecutionStatus",
    "ProjectStatus",
    "ReversibilityDifficulty",
    "RunStatus",
    "SessionStatus",
    "RECONCILABLE_EXECUTION_STATUSES",
    "RETRYABLE_EXECUTION_STATUSES",
    "TERMINAL_APPROVAL_STATUSES",
    "TERMINAL_EXECUTION_STATUSES",
    "TERMINAL_RUN_STATUSES",
    # execution transition matrix
    "ALLOWED_EXECUTION_TRANSITIONS",
    "is_allowed_transition",
    "validate_transition",
    # objects
    "Project",
    "ProjectValidationError",
    "Session",
    "SessionValidationError",
    "Run",
    "RunValidationError",
    "Action",
    "ActionEnvelopeValidationError",
    "ActorRef",
    "TargetRef",
    "Decision",
    "DecisionValidationError",
    "risk_level_for_score",
    "Approval",
    "ApprovalRecordValidationError",
    "Execution",
    "ExecutionValidationError",
    "reject_server_owned_execution_fields",
    # relationships / authorization chain
    "validate_session_in_project",
    "validate_run_in_session",
    "validate_action_in_run",
    "validate_decision_matches_action",
    "validate_approval_matches_decision",
    "authorization_disposition",
    "assert_execution_authorized",
]
