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

from voscus.approvals.authorization import ConsumedApproval
from voscus.capabilities import ActorIdentity
from voscus.db.execution_service import ExecutionService
from voscus.db.service import DatabaseService
from voscus.retry_policy import retry_policy_from_config
from voscus.db.store import append_audit_event
from voscus.engine.action_schema import Action
from voscus.engine.orchestrator import EvaluationResult, evaluate_action
from voscus.engine.provenance import CONNECTOR_OBSERVED
from voscus.guarded_git import normalizer, preflight
from voscus.guarded_git.authorization import CapabilityRegistry, GitExecutionCapability
from voscus.guarded_git.config import GuardedGitConfig
from voscus.guarded_git.errors import (
    AuthorizationRequiredError,
    GuardedGitError,
    OperationBlockedError,
)
from voscus.guarded_git.executor import GitExecutor
from voscus.guarded_git.fingerprint import (
    commit_request_fingerprint,
    stage_request_fingerprint,
    push_request_fingerprint,
)
from voscus.guarded_git.models import (
    GitActionRequest,
    GitCommitRequest,
    GitExecutionResult,
    GitPreflightAssessment,
    GitPublicOutcome,
    GitPushRequest,
    GitPushUpdate,
    GitStageRequest,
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
            https_token_file=config.https_token_file,
            askpass_executable=config.askpass_executable,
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
        self._executor = GitExecutor(
            config, self._registry,
            active_policy_digest=lambda: policy_digest(self._policy_provider.get()),
        )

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
                           decision_id=decision_id, consumed_approval=None)

    def issue_approver_capability(  # pylint: disable=too-many-arguments
        self, assessment: GitPreflightAssessment, evaluation: EvaluationResult,
        *, action_id: str, decision_id: str, consumed_approval: ConsumedApproval,
    ) -> GitExecutionCapability:
        """Mint an approver-issued capability for a CONSUMED persisted approval.

        Takes a ``ConsumedApproval`` rather than an ``ActorIdentity``, for the
        same reason the shared runtime adapters do: an approver capability may
        exist only where a persisted, authenticated, approved record was
        verified and spent (audit Gate 1 items 1-2).
        """
        return self._issue(assessment, evaluation, action_id=action_id,
                           decision_id=decision_id, consumed_approval=consumed_approval)

    def _issue(  # pylint: disable=too-many-arguments
        self, assessment: GitPreflightAssessment, evaluation: EvaluationResult,
        *, action_id: str, decision_id: str,
        consumed_approval: ConsumedApproval | None,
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
            "ttl_seconds": self._config.default_capability_ttl_seconds,
            "warnings": tuple(assessment.warnings)
            + tuple(evaluation.decision_result.reasons),
        }
        if consumed_approval is None:
            return self._registry.issue_engine(approval_reference=None, **common)
        # issue_approver derives the approver from the persisted reviewer and
        # sets approval_reference itself, so neither can be supplied here.
        return self._registry.issue_approver(
            consumed_approval=consumed_approval, **common
        )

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
    def is_mutation(_request: GitActionRequest) -> bool:
        return True

    @staticmethod
    def outer_request_fingerprint(request: GitActionRequest) -> str:
        if isinstance(request, GitStageRequest):
            return stage_request_fingerprint(request)
        if isinstance(request, GitCommitRequest):
            return commit_request_fingerprint(request)
        return push_request_fingerprint(request)

    @staticmethod
    def safe_result(result: GitExecutionResult) -> dict[str, Any]:
        return result.to_dict()

    @staticmethod
    def replay_result(data: dict[str, Any]) -> GitExecutionResult:
        from voscus.guarded_git.models import GitOperation  # pylint: disable=import-outside-toplevel

        return GitExecutionResult(
            operation=GitOperation(data["operation"]), decision=data["decision"],
            warnings=tuple(data.get("warnings", ())),
            public_outcome=GitPublicOutcome(data["public_outcome"]),
            head_before=data.get("head_before"), head_after=data.get("head_after"),
            branch=data.get("branch"), remote=data.get("remote"),
            destination_ref=data.get("destination_ref"),
            exit_code=data.get("exit_code"), summary=data["summary"],
            capability_id=data.get("capability_id", ""),
            operation_id=data.get("operation_id", ""),
        )

    @staticmethod
    def capability_ids(capability: GitExecutionCapability) -> tuple[str, str]:
        return capability.capability_id, capability.operation_id


class GuardedGit:
    """Optional, in-process guarded git capability for standalone use.

    A thin, typed front door onto :class:`~voscus.agent_runtime.AgentRuntime`
    over the same ``_GitConnectorCore`` the runtime adapter uses. It owns the
    connector-level audit trail and the guarded-git exception contract; the
    runtime owns the pipeline, so there is exactly one orchestrator.

    There is no ``authorize()`` method and no ``capability=`` argument. The
    supported flow is: call → ``ESCALATE`` → ``AuthorizationRequiredError``
    carrying the persisted ``approval_id`` → an operator approves through the
    authenticated API → the caller re-invokes the **same** operation with
    ``approval_id=`` (audit Gate 1 items 1-3). See
    ``voscus.guarded_files.service`` for why both were removed, and for why a
    refused ``approval_id`` raises an ``ApprovalAuthorizationError`` subclass
    rather than a ``GuardedGitError``.
    """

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
        # The facade and the runtime drive ONE connector: GitRuntimeConnector is
        # _GitConnectorCore plus the runtime's outcome mapping, so this is the
        # same object the pure-runtime path uses, not a parallel one.
        self._core = GitRuntimeConnector(
            self._config, policy_provider=policy_provider, registry=registry,
            inspector=inspector, clock=clock,
        )
        self._runtime_cache: Any = None

    def commit(  # pylint: disable=too-many-arguments
        self, message: str, *, actor: ActorIdentity, amend: bool = False,
        operation_key: str,
        approval_id: str | None = None,
        runtime_context: Any | None = None,
    ) -> GitExecutionResult:
        """Guarded ``git commit``."""
        request = GitCommitRequest(message=message, amend=amend)
        return self._run(request, actor, operation_key, approval_id, runtime_context)

    def stage(  # pylint: disable=too-many-arguments
        self, paths: tuple[str, ...], *, actor: ActorIdentity, operation_key: str,
        approval_id: str | None = None, runtime_context: Any | None = None,
    ) -> GitExecutionResult:
        """Guarded staging of exact bytes for explicit repository-relative paths."""
        return self._run(
            GitStageRequest(paths=paths), actor, operation_key, approval_id, runtime_context
        )

    def push(  # pylint: disable=too-many-arguments
        self, remote: str, source_ref: str, destination_ref: str, *,
        actor: ActorIdentity, force: bool = False, force_with_lease: bool = False,
        operation_key: str,
        caller_expected_remote_oid: str | None = None, set_upstream: bool = False,
        approval_id: str | None = None,
        runtime_context: Any | None = None,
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
        return self._run(request, actor, operation_key, approval_id, runtime_context)

    def _runtime(self) -> Any:
        """Build (and cache) the runtime over this connection.

        The ``agent_runtime`` import is deliberately inside the method:
        ``agent_runtime.connectors`` transitively imports this package, so a
        module-level import would be circular.
        """
        if self._runtime_cache is None:
            from voscus.agent_runtime import (  # noqa: PLC0415  pylint: disable=import-outside-toplevel
                AgentRuntime,
            )

            self._runtime_cache = AgentRuntime(
                DatabaseService(self._conn), ExecutionService(self._conn),
                retry_policy=retry_policy_from_config(),
            )
        return self._runtime_cache

    def _run(  # pylint: disable=too-many-arguments
        self, request: GitActionRequest, actor: ActorIdentity, operation_key: str,
        approval_id: str | None, runtime_context: Any | None,
    ) -> GitExecutionResult:
        from voscus.agent_runtime import (  # noqa: PLC0415  pylint: disable=import-outside-toplevel
            ApprovalPendingError,
            EvaluatedStage,
            ExecutionBlockedError,
            RuntimeContext,
        )

        # Whether the decision point was reached. A guarded-git error raised
        # before it came from preflight (which this facade audits); one raised
        # after came from the executor (which audits itself).
        reached: list[EvaluatedStage] = []

        def _on_evaluated(stage: EvaluatedStage) -> None:
            reached.append(stage)
            self._audit_stage(
                stage.assessment, actor, "guarded_git_evaluated", stage.decision,
                action_id=stage.action_id, decision_id=stage.decision_id,
            )

        try:
            result = self._runtime().execute(
                self._core, request, runtime_context or RuntimeContext(actor=actor),
                operation_key=operation_key,
                approval_id=approval_id,
                # ESCALATE must raise immediately: waiting out the runtime's
                # 300 s approval_timeout would turn this facade's long-standing
                # "raises AuthorizationRequiredError" contract into a hang.
                wait_for_approval=False,
                on_evaluated=_on_evaluated,
            )
        except ExecutionBlockedError as exc:
            self._audit_stage(
                exc.assessment, actor, "guarded_git_blocked", "BLOCK",
                action_id=exc.action_id, decision_id=exc.decision_id,
            )
            raise OperationBlockedError() from exc
        except ApprovalPendingError as exc:
            self._audit_stage(
                exc.assessment, actor, "guarded_git_authorization_required", "ESCALATE",
                action_id=exc.action_id, decision_id=exc.decision_id,
                escalation_id=exc.approval_id,
            )
            raise AuthorizationRequiredError(
                assessment=exc.assessment, approval_id=exc.approval_id
            ) from exc
        except GuardedGitError as exc:
            if not reached:
                self._audit_preflight_rejected(request, actor, exc)
            raise
        return result.connector_result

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

    def _audit_stage(  # pylint: disable=too-many-arguments
        self, assessment: GitPreflightAssessment | None, actor: ActorIdentity,
        event_type: str, decision: str, *, action_id: str | None = None,
        decision_id: str | None = None, escalation_id: str | None = None,
    ) -> None:
        self._commit_event(
            event_type, actor,
            {"stage": event_type,
             **(assessment.to_audit_metadata() if assessment is not None else {})},
            decision=decision, action_id=action_id, decision_id=decision_id,
            escalation_id=escalation_id,
        )

    def _commit_event(  # pylint: disable=too-many-arguments
        self, event_type: str, actor: ActorIdentity, metadata: dict[str, Any],
        *, decision: str | None, action_id: str | None = None,
        decision_id: str | None = None, escalation_id: str | None = None,
    ) -> None:
        """Append one connector-level audit event with REAL linkage.

        These ids used to be passed as ``action_id=None`` and duplicated into
        metadata_json, which cannot be joined or indexed — the audit's "weak
        audit linkage" finding. Only preflight rejection legitimately has no
        action: it fires before normalization (see
        voscus.db.audit_linkage.AUDIT_LINKAGE).
        """

        append_audit_event(
            self._conn, event_type=event_type, actor_type=_audit_actor_type(actor),
            actor_id=actor.actor_id, action_id=action_id,
            decision_id=decision_id, escalation_id=escalation_id, decision=decision,
            metadata={"audit_schema_version": "1.0", "actor": actor.to_dict(), **metadata},
        )
        self._conn.commit()
