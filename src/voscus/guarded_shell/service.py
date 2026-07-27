"""GuardedShell facade — the agent-facing entry point (D7, D8, D11, S1).

Wires the pipeline: preflight → canonical Action + ConnectorObservation →
``evaluate_action`` (via this capability's own shell PolicyProvider) → decision
branch → executor → hash-chained audit. Every attempt is audited, including
structural preflight rejections, policy blocks, and escalations. The public
interface is argv-only (no raw command string, S1).
"""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import UTC, datetime
from typing import Callable, Mapping, Sequence
from uuid import uuid4

from voscus.capabilities import ActorIdentity
from voscus.db.store import append_audit_event
from voscus.engine.orchestrator import EvaluationResult, evaluate_action
from voscus.engine.policy_engine import PolicySet
from voscus.engine.provenance import CONNECTOR_OBSERVED
from voscus.engine.types import FinalDecision
from voscus.policy_provider import PolicyProvider
from voscus.guarded_files.git_inspector import GitInspector
from voscus.guarded_shell import normalizer, preflight
from voscus.guarded_shell.authorization import CapabilityRegistry, ShellExecutionCapability
from voscus.guarded_shell.config import GuardedShellConfig
from voscus.guarded_shell.errors import (
    AuthorizationRequiredError,
    GuardedShellError,
    OperationBlockedError,
)
from voscus.guarded_shell.executor import ShellExecutor
from voscus.guarded_shell.models import (
    NetworkDeclaration,
    ShellActionRequest,
    ShellExecutionResult,
    ShellPreflightAssessment,
    StdinPolicy,
)

__all__ = ["GuardedShell"]

_VALID_ACTOR_TYPES = frozenset({"agent", "human", "system", "admin"})


def _audit_actor_type(actor: ActorIdentity) -> str:
    return actor.actor_type if actor.actor_type in _VALID_ACTOR_TYPES else "system"


def _policy_digest(policy_set: PolicySet) -> str:
    material = "|".join(
        [
            policy_set.name, policy_set.policy_version,
            *(r.id for r in policy_set.hard_blocks),
            *(r.id for r in policy_set.require_approval),
            *(r.id for r in policy_set.warn),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class GuardedShell:
    """Optional, in-process guarded shell execution capability."""

    def __init__(  # pylint: disable=too-many-arguments
        self,
        conn: sqlite3.Connection,
        *,
        config: GuardedShellConfig | None = None,
        policy_provider: PolicyProvider | None = None,
        registry: CapabilityRegistry | None = None,
        git_inspector: GitInspector | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._config = config or GuardedShellConfig.from_config()
        self._conn = conn
        self._policy_provider = policy_provider or PolicyProvider.from_file(
            self._config.policy_path
        )
        self._clock = clock or (lambda: datetime.now(UTC))
        self._registry = registry or CapabilityRegistry(clock=self._clock)
        self._git = git_inspector or GitInspector()
        self._executor = ShellExecutor(self._config, self._registry, clock=self._clock)

    def run(  # pylint: disable=too-many-arguments
        self,
        executable: str,
        arguments: Sequence[str] = (),
        *,
        actor: ActorIdentity,
        working_directory: str = ".",
        environment: Mapping[str, str] | None = None,
        timeout_seconds: float | None = None,
        declared_paths: Sequence[str] = (),
        declared_network: NetworkDeclaration | None = None,
        stdin_policy: StdinPolicy | None = None,
        capability: ShellExecutionCapability | None = None,
    ) -> ShellExecutionResult:
        """Guarded ``guarded_shell.run`` — argv-only (no raw command string)."""
        request = ShellActionRequest(
            executable=executable,
            arguments=tuple(arguments),
            working_directory=working_directory,
            environment=environment,
            timeout_seconds=timeout_seconds,
            declared_paths=tuple(declared_paths),
            declared_network=declared_network or NetworkDeclaration(),
            stdin_policy=stdin_policy or StdinPolicy(),
        )
        return self._run(request, actor, capability)

    def authorize(
        self,
        assessment: ShellPreflightAssessment,
        *,
        approver: ActorIdentity,
        approval_reference: str | None = None,
        ttl_seconds: int | None = None,
    ) -> ShellExecutionCapability:
        """Mint an approver-issued capability for an escalated assessment."""
        evaluation, action, decision, decision_id = self._evaluate(assessment)
        if decision is FinalDecision.BLOCK:
            raise OperationBlockedError()
        policy_set = self._policy_provider.get()
        return self._registry.issue_approver(
            approver=approver,
            request_fingerprint=assessment.request_fingerprint,
            assessment_fingerprint=assessment.assessment_fingerprint,
            action_id=str(action.id),
            decision_id=decision_id,
            decision=decision.value,
            policy_version=policy_set.policy_version,
            policy_digest=_policy_digest(policy_set),
            approval_reference=approval_reference,
            ttl_seconds=self._clamp_ttl(ttl_seconds),
            warnings=self._warnings(assessment, evaluation),
        )

    # --- pipeline ---
    def _run(
        self,
        request: ShellActionRequest,
        actor: ActorIdentity,
        capability: ShellExecutionCapability | None,
    ) -> ShellExecutionResult:
        if capability is not None:
            return self._executor.execute(
                request, capability, actor=actor, conn=self._conn,
                git_inspector=self._git,
            )
        try:
            assessment = preflight.assess(
                request, actor, self._config, git_inspector=self._git
            )
        except GuardedShellError as exc:
            self._audit_preflight_rejected(request, actor, exc)
            raise

        evaluation, action, decision, decision_id = self._evaluate(assessment)
        self._audit_evaluated(assessment, actor, decision, decision_id, evaluation)

        if decision is FinalDecision.BLOCK:
            self._audit_stage(assessment, actor, "guarded_shell_blocked",
                              decision.value, {"decision_id": decision_id})
            raise OperationBlockedError()
        if decision is FinalDecision.ESCALATE:
            self._audit_stage(assessment, actor, "guarded_shell_authorization_required",
                              decision.value, {"decision_id": decision_id})
            raise AuthorizationRequiredError(assessment=assessment)

        policy_set = self._policy_provider.get()
        capability = self._registry.issue_engine(
            request_fingerprint=assessment.request_fingerprint,
            assessment_fingerprint=assessment.assessment_fingerprint,
            action_id=str(action.id),
            decision_id=decision_id,
            decision=decision.value,
            policy_version=policy_set.policy_version,
            policy_digest=_policy_digest(policy_set),
            approval_reference=None,
            ttl_seconds=self._config.default_capability_ttl_seconds,
            warnings=self._warnings(assessment, evaluation),
        )
        return self._executor.execute(
            request, capability, actor=actor, conn=self._conn, git_inspector=self._git
        )

    def _evaluate(
        self, assessment: ShellPreflightAssessment
    ) -> tuple[EvaluationResult, object, FinalDecision, str]:
        action, observation = normalizer.build_action_and_observation(assessment)
        policy_set = self._policy_provider.get()
        evaluation = evaluate_action(
            action=action, policy_set=policy_set, observation=observation,
            facts_source=CONNECTOR_OBSERVED,
        )
        return (
            evaluation, action, evaluation.decision_result.decision,
            f"shdec_{uuid4()}",
        )

    def _clamp_ttl(self, ttl_seconds: int | None) -> int:
        if ttl_seconds is None:
            return self._config.default_capability_ttl_seconds
        return max(1, min(int(ttl_seconds), self._config.max_capability_ttl_seconds))

    @staticmethod
    def _warnings(
        assessment: ShellPreflightAssessment, evaluation: EvaluationResult
    ) -> tuple[str, ...]:
        return tuple(assessment.warnings) + tuple(evaluation.decision_result.reasons)

    # --- audit helpers ---
    def _audit_preflight_rejected(
        self, request: ShellActionRequest, actor: ActorIdentity, exc: GuardedShellError,
    ) -> None:
        metadata = {
            "audit_schema_version": "1.0",
            "actor": actor.to_dict(),
            "stage": "preflight",
            "operation": "execute",
            "executable": request.executable,
            "failure_code": exc.code,
        }
        self._commit_event("guarded_shell_preflight_rejected", actor, metadata, None)

    def _audit_evaluated(  # pylint: disable=too-many-arguments
        self, assessment: ShellPreflightAssessment, actor: ActorIdentity,
        decision: FinalDecision, decision_id: str, evaluation: EvaluationResult,
    ) -> None:
        metadata = {
            "audit_schema_version": "1.0",
            "actor": actor.to_dict(),
            "stage": "evaluated",
            "decision": decision.value,
            "decision_id": decision_id,
            "triggered_rules": list(evaluation.decision_result.triggered_rules),
            **assessment.to_audit_metadata(),
        }
        self._commit_event("guarded_shell_evaluated", actor, metadata, decision.value)

    def _audit_stage(  # pylint: disable=too-many-arguments
        self, assessment: ShellPreflightAssessment, actor: ActorIdentity,
        event_type: str, decision: str, extra: dict[str, object],
    ) -> None:
        metadata = {
            "audit_schema_version": "1.0",
            "actor": actor.to_dict(),
            "decision": decision,
            **extra,
            **assessment.to_audit_metadata(),
        }
        self._commit_event(event_type, actor, metadata, decision)

    def _commit_event(
        self, event_type: str, actor: ActorIdentity, metadata: dict[str, object],
        decision: str | None,
    ) -> None:
        append_audit_event(
            self._conn, event_type=event_type, actor_type=_audit_actor_type(actor),
            actor_id=actor.actor_id, action_id=None, decision=decision, metadata=metadata,
        )
        self._conn.commit()
