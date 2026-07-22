"""Plain test factories for the Phase 1 canonical domain model.

Mirrors the style of tests/factories.py (plain functions, dict overrides) —
kept as a separate module rather than added to factories.py so Phase 0's own
factories file is untouched.
"""

from __future__ import annotations

from datetime import UTC, datetime

from voscus.domain_model.action import Action, ActorRef, TargetRef
from voscus.domain_model.approval import Approval
from voscus.domain_model.common import compute_request_fingerprint
from voscus.domain_model.decision import Decision, risk_level_for_score
from voscus.domain_model.enums import (
    ActionType,
    ActorType,
    ApprovalStatus,
    DecisionOutcome,
    ExecutionScope,
    ExecutionStatus,
    ProjectStatus,
    RunStatus,
    SessionStatus,
)
from voscus.domain_model.execution import Execution
from voscus.domain_model.project import Project
from voscus.domain_model.run import Run
from voscus.domain_model.session import Session
from voscus.engine.action_schema import ActionContext, ActionPermissions, ActionReversibility

FIXED_NOW = datetime(2026, 7, 22, 12, 0, tzinfo=UTC)


def make_actor(**overrides) -> ActorRef:
    defaults = {"actor_type": ActorType.AGENT, "actor_id": "agent-1"}
    defaults.update(overrides)
    return ActorRef(**defaults)


def make_target(**overrides) -> TargetRef:
    defaults = {
        "resource_type": "pull_request",
        "resource_id": "repo:org/project",
        "provider": "github",
    }
    defaults.update(overrides)
    return TargetRef(**defaults)


def make_canonical_action(**overrides) -> Action:
    defaults = {
        "actor": make_actor(),
        "action_type": ActionType.CODE_WRITE,
        "target": make_target(),
        "execution_scope": ExecutionScope.REPOSITORY,
        "context": ActionContext(goal="Update the README", plan=None, environment="staging"),
        "permissions": ActionPermissions(roles=["engineer"], can_override=False, requires_approval=False),
        "reversibility": ActionReversibility(is_reversible=True, difficulty="easy", time_estimate=None),
        "parameters": {},
        "requested_at": FIXED_NOW,
        "source": "github",
    }
    defaults.update(overrides)
    return Action(**defaults)


def make_project(**overrides) -> Project:
    defaults = {
        "name": "voscus-core",
        "status": ProjectStatus.ACTIVE,
        "created_at": FIXED_NOW,
        "updated_at": FIXED_NOW,
    }
    defaults.update(overrides)
    return Project(**defaults)


def make_session(*, project_id: str | None = None, **overrides) -> Session:
    resolved_project_id = make_project().project_id if project_id is None else project_id
    defaults = {
        "project_id": resolved_project_id,
        "actor": make_actor(),
        "source": "cli",
        "status": SessionStatus.ACTIVE,
        "started_at": FIXED_NOW,
        "created_at": FIXED_NOW,
    }
    defaults.update(overrides)
    return Session(**defaults)


def make_run(*, project_id: str | None = None, session_id: str | None = None, **overrides) -> Run:
    resolved_project_id = make_project().project_id if project_id is None else project_id
    resolved_session_id = (
        make_session(project_id=resolved_project_id).session_id if session_id is None else session_id
    )
    defaults = {
        "project_id": resolved_project_id,
        "session_id": resolved_session_id,
        "run_type": "agent_task",
        "status": RunStatus.PENDING,
        "initiated_by": "agent-1",
        "created_at": FIXED_NOW,
        "updated_at": FIXED_NOW,
    }
    defaults.update(overrides)
    return Run(**defaults)


def make_decision(*, action_id: str | None = None, **overrides) -> Decision:
    risk_score = overrides.pop("risk_score", 0.1)
    resolved_action_id = make_canonical_action().action_id if action_id is None else action_id
    defaults = {
        "action_id": resolved_action_id,
        "outcome": DecisionOutcome.ALLOW,
        "risk_score": risk_score,
        "risk_level": risk_level_for_score(risk_score),
        "explanation": "Allowed because no blocking policy matched",
        "policy_version": "2026.06.09",
        "evaluated_at": FIXED_NOW,
        "requires_approval": False,
    }
    defaults.update(overrides)
    return Decision(**defaults)


def make_escalate_decision(*, action_id: str | None = None, **overrides) -> Decision:
    defaults = {
        "outcome": DecisionOutcome.ESCALATE,
        "requires_approval": True,
        "explanation": "Requires approval due to policy",
    }
    defaults.update(overrides)
    return make_decision(action_id=action_id, **defaults)


def make_approval(*, decision_id: str | None = None, action_id: str | None = None, **overrides) -> Approval:
    resolved_action_id = make_canonical_action().action_id if action_id is None else action_id
    resolved_decision_id = (
        make_escalate_decision(action_id=resolved_action_id).decision_id if decision_id is None else decision_id
    )
    defaults = {
        "decision_id": resolved_decision_id,
        "action_id": resolved_action_id,
        "status": ApprovalStatus.PENDING,
        "requested_at": FIXED_NOW,
    }
    defaults.update(overrides)
    return Approval(**defaults)


def make_execution(*, action_id: str | None = None, decision_id: str | None = None, **overrides) -> Execution:
    resolved_action_id = make_canonical_action().action_id if action_id is None else action_id
    resolved_decision_id = (
        make_decision(action_id=resolved_action_id).decision_id if decision_id is None else decision_id
    )
    fingerprint = compute_request_fingerprint(
        operation="create_execution", action_id=resolved_action_id, decision_id=resolved_decision_id,
        approval_id=overrides.get("approval_id"), project_id=overrides.get("project_id"),
        session_id=overrides.get("session_id"), run_id=overrides.get("run_id"),
        executor_type="connector", executor_id="github-1",
    )
    defaults = {
        "action_id": resolved_action_id,
        "decision_id": resolved_decision_id,
        "status": ExecutionStatus.PENDING,
        "executor_type": "connector",
        "executor_id": "github-1",
        "request_id": "req-exec-1",
        "request_fingerprint": fingerprint,
        "created_at": FIXED_NOW,
    }
    defaults.update(overrides)
    return Execution(**defaults)
