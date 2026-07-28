"""Guarded git facade + runtime connector adapter (D1, D8).

``GuardedGit`` is the optional in-process capability for standalone use (assess →
evaluate → capability → execute → audit). ``GitRuntimeConnector`` is the
runtime-facing adapter that conforms to the structural ``RuntimeConnector``
protocol (agent_runtime) and **owns capability issuance** — so the shipped
``AgentRuntime`` drives guarded git unchanged.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from typing import Any, Callable

from voscus.capabilities import ActorIdentity
from voscus.db.store import append_audit_event
from voscus.engine.action_schema import Action
from voscus.engine.orchestrator import EvaluationResult, evaluate_action
from voscus.engine.provenance import CONNECTOR_OBSERVED
from voscus.engine.types import FinalDecision
from voscus.guarded_git import normalizer, preflight
from voscus.guarded_git.authorization import CapabilityRegistry, GitExecutionCapability
from voscus.guarded_git.config import GuardedGitConfig
from voscus.guarded_git.errors import (
    AuthorizationRequiredError,
    GuardedGitError,
    OperationBlockedError,
)
from voscus.guarded_git.executor import GitExecutor
from voscus.guarded_git.models import (
    GitActionRequest,
    GitCommitRequest,
    GitExecutionResult,
    GitPreflightAssessment,
    GitPublicOutcome,
    GitPushRequest,
    GitPushUpdate,
)
from voscus.guarded_git.policy import policy_digest
from voscus.guarded_git.repository import GitRepositoryInspector, make_git_runner
from voscus.domain_model.enums import ExecutionStatus
from voscus.policy_provider import PolicyProvider

__all__ = ["GuardedGit", "GitRuntimeConnector"]

_VALID_ACTOR_TYPES = frozenset({"agent", "human", "system", "admin"})


def _audit_actor_type(actor: ActorIdentity) -> str:
    return actor.actor_type if actor.actor_type in _VALID_ACTOR_TYPES else "system"


def _build_inspector(config: GuardedGitConfig) -> GitRepositoryInspector:
    return GitRepositoryInspector(
        make_git_runner(
            config.git_executable,
            timeout_seconds=config.ls_remote_timeout_seconds,
            output_limit=config.max_output_bytes,
        )
    )


class _GitConnectorCore:
    """Shared assess/evaluate/issue/execute plumbing (facade + runtime adapter)."""

    def __init__(  # pylint: disable=too-many-arguments
        self,
        config: GuardedGitConfig,
        *,
        policy_provider: PolicyProvider | None = None,
        registry: CapabilityRegistry | None = None,
        inspector: GitRepositoryInspector | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._config = config
        self._policy_provider = policy_provider or PolicyProvider.from_file(config.policy_path)
        self._clock = clock or (lambda: datetime.now(UTC))
        self._registry = registry or CapabilityRegistry(clock=self._clock)
        self._inspector = inspector or _build_inspector(config)
        self._executor = GitExecutor(config, self._registry)

    def assess(self, request: GitActionRequest, actor: ActorIdentity) -> GitPreflightAssessment:
        return preflight.assess(request, actor, self._config, inspector=self._inspector)

    def build_and_evaluate(
        self, assessment: GitPreflightAssessment
    ) -> tuple[Action, EvaluationResult]:
        action, observation = normalizer.build_action_and_observation(assessment)
        evaluation = evaluate_action(
            action=action, policy_set=self._policy_provider.get(),
            observation=observation, facts_source=CONNECTOR_OBSERVED,
        )
        return action, evaluation

    def issue_engine_capability(
        self, assessment: GitPreflightAssessment, evaluation: EvaluationResult,
        *, action_id: str, decision_id: str,
    ) -> GitExecutionCapability:
        return self._issue(assessment, evaluation, action_id=action_id,
                           decision_id=decision_id, approver=None)

    def issue_approver_capability(  # pylint: disable=too-many-arguments
        self, assessment: GitPreflightAssessment, evaluation: EvaluationResult,
        *, action_id: str, decision_id: str, approver: ActorIdentity,
    ) -> GitExecutionCapability:
        return self._issue(assessment, evaluation, action_id=action_id,
                           decision_id=decision_id, approver=approver)

    def _issue(  # pylint: disable=too-many-arguments
        self, assessment: GitPreflightAssessment, evaluation: EvaluationResult,
        *, action_id: str, decision_id: str, approver: ActorIdentity | None,
    ) -> GitExecutionCapability:
        policy_set = self._policy_provider.get()
        common = {
            "request_fingerprint": assessment.request_fingerprint,
            "assessment_fingerprint": assessment.assessment_fingerprint,
            "action_id": action_id,
            "decision_id": decision_id,
            "decision": evaluation.decision_result.decision.value,
            "policy_version": policy_set.policy_version,
            "policy_digest": policy_digest(policy_set),
            "approval_reference": None,
            "ttl_seconds": self._config.default_capability_ttl_seconds,
            "warnings": tuple(assessment.warnings)
            + tuple(evaluation.decision_result.reasons),
        }
        if approver is None:
            return self._registry.issue_engine(**common)
        return self._registry.issue_approver(approver=approver, **common)

    def execute(
        self, request: GitActionRequest, capability: GitExecutionCapability,
        actor: ActorIdentity, conn: sqlite3.Connection,
    ) -> GitExecutionResult:
        return self._executor.execute(
            request, capability, actor=actor, conn=conn, inspector=self._inspector
        )


class GitRuntimeConnector(_GitConnectorCore):
    """Runtime adapter over ``voscus.guarded_git`` (conforms to RuntimeConnector)."""

    name = "guarded_git"

    _OUTCOMES = {
        GitPublicOutcome.SUCCEEDED: ExecutionStatus.SUCCEEDED,
        GitPublicOutcome.FAILED: ExecutionStatus.FAILED,
        GitPublicOutcome.NOT_EXECUTED: ExecutionStatus.FAILED,
    }

    def outcome(self, result: GitExecutionResult) -> ExecutionStatus:
        return self._OUTCOMES.get(result.public_outcome, ExecutionStatus.UNKNOWN)

    @staticmethod
    def capability_ids(capability: GitExecutionCapability) -> tuple[str, str]:
        return capability.capability_id, capability.operation_id


class GuardedGit:
    """Optional, in-process guarded git capability for standalone use."""

    def __init__(  # pylint: disable=too-many-arguments
        self,
        conn: sqlite3.Connection,
        *,
        config: GuardedGitConfig | None = None,
        policy_provider: PolicyProvider | None = None,
        registry: CapabilityRegistry | None = None,
        inspector: GitRepositoryInspector | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._config = config or GuardedGitConfig.from_config()
        self._conn = conn
        self._core = _GitConnectorCore(
            self._config, policy_provider=policy_provider, registry=registry,
            inspector=inspector, clock=clock,
        )

    def commit(
        self, message: str, *, actor: ActorIdentity, amend: bool = False,
        capability: GitExecutionCapability | None = None,
    ) -> GitExecutionResult:
        """Guarded ``git commit``."""
        request = GitCommitRequest(message=message, amend=amend)
        return self._run(request, actor, capability)

    def push(  # pylint: disable=too-many-arguments
        self, remote: str, source_ref: str, destination_ref: str, *,
        actor: ActorIdentity, force: bool = False, force_with_lease: bool = False,
        caller_expected_remote_oid: str | None = None, set_upstream: bool = False,
        capability: GitExecutionCapability | None = None,
    ) -> GitExecutionResult:
        """Guarded ``git push`` of one branch update."""
        request = GitPushRequest(
            remote=remote, force=force, force_with_lease=force_with_lease,
            set_upstream=set_upstream,
            updates=(GitPushUpdate(
                source_ref=source_ref, destination_ref=destination_ref,
                caller_expected_remote_oid=caller_expected_remote_oid,
            ),),
        )
        return self._run(request, actor, capability)

    def authorize(
        self, assessment: GitPreflightAssessment, *, approver: ActorIdentity,
        action_id: str = "standalone", decision_id: str = "standalone",
    ) -> GitExecutionCapability:
        """Mint an approver capability for a pending ESCALATE assessment."""
        _action, evaluation = self._core.build_and_evaluate(assessment)
        return self._core.issue_approver_capability(
            assessment, evaluation, action_id=action_id, decision_id=decision_id,
            approver=approver,
        )

    def _run(
        self, request: GitActionRequest, actor: ActorIdentity,
        capability: GitExecutionCapability | None,
    ) -> GitExecutionResult:
        if capability is not None:
            return self._core.execute(request, capability, actor, self._conn)
        try:
            assessment = self._core.assess(request, actor)
        except GuardedGitError as exc:
            self._audit_preflight_rejected(request, actor, exc)
            raise
        _action, evaluation = self._core.build_and_evaluate(assessment)
        decision = evaluation.decision_result.decision
        self._audit_stage(assessment, actor, "guarded_git_evaluated", decision.value)
        if decision is FinalDecision.BLOCK:
            self._audit_stage(assessment, actor, "guarded_git_blocked", decision.value)
            raise OperationBlockedError()
        if decision is FinalDecision.ESCALATE:
            self._audit_stage(
                assessment, actor, "guarded_git_authorization_required", decision.value
            )
            raise AuthorizationRequiredError(assessment=assessment)
        capability = self._core.issue_engine_capability(
            assessment, evaluation, action_id="standalone", decision_id="standalone"
        )
        return self._core.execute(request, capability, actor, self._conn)

    # --- audit helpers ---
    def _audit_preflight_rejected(
        self, request: GitActionRequest, actor: ActorIdentity, exc: GuardedGitError
    ) -> None:
        self._commit_event(
            "guarded_git_preflight_rejected", actor,
            {"stage": "preflight", "operation": request.operation.value,
             "failure_code": exc.code},
            decision=None,
        )

    def _audit_stage(
        self, assessment: GitPreflightAssessment, actor: ActorIdentity,
        event_type: str, decision: str,
    ) -> None:
        self._commit_event(
            event_type, actor, {"stage": event_type, **assessment.to_audit_metadata()},
            decision=decision,
        )

    def _commit_event(
        self, event_type: str, actor: ActorIdentity, metadata: dict[str, Any],
        *, decision: str | None,
    ) -> None:
        append_audit_event(
            self._conn, event_type=event_type, actor_type=_audit_actor_type(actor),
            actor_id=actor.actor_id, action_id=None, decision=decision,
            metadata={"audit_schema_version": "1.0", "actor": actor.to_dict(), **metadata},
        )
        self._conn.commit()
