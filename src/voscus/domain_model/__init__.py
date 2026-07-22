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
    LifecycleError,
    RelationshipError,
    new_id,
)
from voscus.domain_model.decision import Decision, DecisionValidationError, risk_level_for_score
from voscus.domain_model.enums import (
    ActionType,
    ActorType,
    ApprovalStatus,
    DecisionOutcome,
    ExecutionScope,
    ExecutionStatus,
    ProjectStatus,
    ReversibilityDifficulty,
    RunStatus,
    SessionStatus,
    TERMINAL_APPROVAL_STATUSES,
    TERMINAL_EXECUTION_STATUSES,
    TERMINAL_RUN_STATUSES,
)
from voscus.domain_model.execution import Execution, ExecutionValidationError
from voscus.domain_model.project import Project, ProjectValidationError
from voscus.domain_model.relationships import (
    authorize_execution,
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
    "new_id",
    # enums
    "ActionType",
    "ActorType",
    "ApprovalStatus",
    "DecisionOutcome",
    "ExecutionScope",
    "ExecutionStatus",
    "ProjectStatus",
    "ReversibilityDifficulty",
    "RunStatus",
    "SessionStatus",
    "TERMINAL_APPROVAL_STATUSES",
    "TERMINAL_EXECUTION_STATUSES",
    "TERMINAL_RUN_STATUSES",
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
    # relationships / authorization chain
    "validate_session_in_project",
    "validate_run_in_session",
    "validate_action_in_run",
    "validate_decision_matches_action",
    "validate_approval_matches_decision",
    "authorize_execution",
]
