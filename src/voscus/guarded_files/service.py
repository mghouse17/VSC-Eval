"""GuardedFilesystem facade — the agent-facing entry point (D3, D9, D10, D14).

Wires the pipeline together: preflight → canonical Action + ConnectorObservation
→ ``evaluate_action`` (through this capability's own filesystem PolicyProvider) →
decision branch → executor → hash-chained audit. Every attempt is audited,
including structural preflight rejections, policy blocks, and escalations that
have no execution.

Decision semantics (R23): ALLOW executes; WARN executes and returns/records
warnings; ESCALATE raises ``AuthorizationRequiredError`` (a trusted approver mints
a capability via :meth:`authorize`); BLOCK never executes. Credential reads and
other structural conditions are refused before evaluation.
"""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import UTC, datetime
from typing import Callable
from uuid import uuid4

from voscus.db.store import append_audit_event
from voscus.engine.orchestrator import EvaluationResult, evaluate_action
from voscus.engine.policy_engine import PolicySet
from voscus.engine.provenance import CONNECTOR_OBSERVED
from voscus.engine.types import FinalDecision
from voscus.policy_provider import PolicyProvider
from voscus.guarded_files import normalizer, preflight
from voscus.guarded_files.authorization import (
    CapabilityRegistry,
    FilesystemExecutionCapability,
)
from voscus.guarded_files.config import GuardedFilesystemConfig
from voscus.guarded_files.errors import (
    AuthorizationRequiredError,
    GuardedFilesystemError,
    OperationBlockedError,
)
from voscus.guarded_files.executor import FilesystemExecutor
from voscus.guarded_files.git_inspector import GitInspector
from voscus.guarded_files.models import (
    ActorIdentity,
    FilesystemActionRequest,
    FilesystemDeleteResult,
    FilesystemMkdirResult,
    FilesystemMoveResult,
    FilesystemOperation,
    FilesystemPreflightAssessment,
    FilesystemReadResult,
    FilesystemRenameResult,
    FilesystemResult,
    FilesystemWriteResult,
)

__all__ = ["GuardedFilesystem"]

_VALID_ACTOR_TYPES = frozenset({"agent", "human", "system", "admin"})


def _audit_actor_type(actor: ActorIdentity) -> str:
    return actor.actor_type if actor.actor_type in _VALID_ACTOR_TYPES else "system"


def _policy_digest(policy_set: PolicySet) -> str:
    """Stable digest of the loaded filesystem policy (stronger than version, C2)."""
    material = "|".join(
        [
            policy_set.name,
            policy_set.policy_version,
            *(r.id for r in policy_set.hard_blocks),
            *(r.id for r in policy_set.require_approval),
            *(r.id for r in policy_set.warn),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class GuardedFilesystem:
    """Optional, in-process guarded filesystem capability."""

    def __init__(  # pylint: disable=too-many-arguments
        self,
        conn: sqlite3.Connection,
        *,
        config: GuardedFilesystemConfig | None = None,
        policy_provider: PolicyProvider | None = None,
        registry: CapabilityRegistry | None = None,
        git_inspector: GitInspector | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        # Fails closed with CapabilityUnavailableError if the workspace is unset.
        self._config = config or GuardedFilesystemConfig.from_config()
        self._conn = conn
        self._policy_provider = policy_provider or PolicyProvider.from_file(
            self._config.policy_path
        )
        self._clock = clock or (lambda: datetime.now(UTC))
        self._registry = registry or CapabilityRegistry(clock=self._clock)
        self._git = git_inspector or GitInspector()
        self._executor = FilesystemExecutor(
            self._config, self._registry, clock=self._clock
        )

    # --- public operations ---
    def read(
        self, path: str, *, actor: ActorIdentity,
        capability: FilesystemExecutionCapability | None = None,
    ) -> FilesystemReadResult:
        """Guarded ``guarded_files.read``."""
        request = FilesystemActionRequest(
            operation=FilesystemOperation.READ, path=path
        )
        return self._run(request, actor, capability)  # type: ignore[return-value]

    def write(  # pylint: disable=too-many-arguments
        self, path: str, content: bytes | str, *, actor: ActorIdentity,
        overwrite: bool = False, create_parents: bool = False,
        capability: FilesystemExecutionCapability | None = None,
    ) -> FilesystemWriteResult:
        """Guarded ``guarded_files.write``."""
        request = FilesystemActionRequest(
            operation=FilesystemOperation.WRITE, path=path, content=content,
            overwrite=overwrite, create_parents=create_parents,
        )
        return self._run(request, actor, capability)  # type: ignore[return-value]

    def delete(
        self, path: str, *, actor: ActorIdentity, recursive: bool = False,
        capability: FilesystemExecutionCapability | None = None,
    ) -> FilesystemDeleteResult:
        """Guarded ``guarded_files.delete``."""
        request = FilesystemActionRequest(
            operation=FilesystemOperation.DELETE, path=path, recursive=recursive
        )
        return self._run(request, actor, capability)  # type: ignore[return-value]

    def mkdir(
        self, path: str, *, actor: ActorIdentity, create_parents: bool = False,
        capability: FilesystemExecutionCapability | None = None,
    ) -> FilesystemMkdirResult:
        """Guarded ``guarded_files.mkdir``."""
        request = FilesystemActionRequest(
            operation=FilesystemOperation.MKDIR, path=path, create_parents=create_parents
        )
        return self._run(request, actor, capability)  # type: ignore[return-value]

    def rename(  # pylint: disable=too-many-arguments
        self, path: str, destination: str, *, actor: ActorIdentity,
        overwrite: bool = False, create_parents: bool = False,
        capability: FilesystemExecutionCapability | None = None,
    ) -> FilesystemRenameResult:
        """Guarded ``guarded_files.rename``."""
        request = FilesystemActionRequest(
            operation=FilesystemOperation.RENAME, path=path, destination=destination,
            overwrite=overwrite, create_parents=create_parents,
        )
        return self._run(request, actor, capability)  # type: ignore[return-value]

    def move(  # pylint: disable=too-many-arguments
        self, path: str, destination: str, *, actor: ActorIdentity,
        overwrite: bool = False, recursive: bool = False, create_parents: bool = False,
        capability: FilesystemExecutionCapability | None = None,
    ) -> FilesystemMoveResult:
        """Guarded ``guarded_files.move``."""
        request = FilesystemActionRequest(
            operation=FilesystemOperation.MOVE, path=path, destination=destination,
            overwrite=overwrite, recursive=recursive, create_parents=create_parents,
        )
        return self._run(request, actor, capability)  # type: ignore[return-value]

    # --- approval ---
    def authorize(
        self,
        assessment: FilesystemPreflightAssessment,
        *,
        approver: ActorIdentity,
        approval_reference: str | None = None,
        ttl_seconds: int | None = None,
    ) -> FilesystemExecutionCapability:
        """Mint an approver-issued capability for an escalated assessment (R3/R30).

        Re-evaluates the assessment to obtain the current decision; refuses to
        authorize a BLOCK. The returned capability is bound to the assessment's
        request and assessment fingerprints and is single-use.
        """
        evaluation, action, decision, decision_id = self._evaluate(assessment)
        if decision is FinalDecision.BLOCK:
            raise OperationBlockedError()
        ttl = self._clamp_ttl(ttl_seconds)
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
            ttl_seconds=ttl,
            warnings=self._warnings(assessment, evaluation),
        )

    # --- pipeline ---
    def _run(
        self,
        request: FilesystemActionRequest,
        actor: ActorIdentity,
        capability: FilesystemExecutionCapability | None,
    ) -> FilesystemResult:
        if capability is not None:
            return self._executor.execute(
                request, capability, actor=actor, conn=self._conn,
                git_inspector=self._git,
            )
        try:
            assessment = preflight.assess(
                request, actor, self._config, git_inspector=self._git
            )
        except GuardedFilesystemError as exc:
            self._audit_preflight_rejected(request, actor, exc)
            raise

        evaluation, action, decision, decision_id = self._evaluate(assessment)
        self._audit_evaluated(assessment, actor, decision, decision_id, evaluation)

        if decision is FinalDecision.BLOCK:
            self._audit_stage(
                assessment, actor, "guarded_fs_blocked", decision.value,
                {"decision_id": decision_id},
            )
            raise OperationBlockedError()
        if decision is FinalDecision.ESCALATE:
            self._audit_stage(
                assessment, actor, "guarded_fs_authorization_required",
                decision.value, {"decision_id": decision_id},
            )
            raise AuthorizationRequiredError(assessment=assessment)

        # ALLOW / WARN: mint an engine capability and execute.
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
        self, assessment: FilesystemPreflightAssessment
    ) -> tuple[EvaluationResult, object, FinalDecision, str]:
        action, observation = normalizer.build_action_and_observation(assessment)
        policy_set = self._policy_provider.get()
        evaluation = evaluate_action(
            action=action,
            policy_set=policy_set,
            observation=observation,
            facts_source=CONNECTOR_OBSERVED,
        )
        decision = evaluation.decision_result.decision
        decision_id = f"fsdec_{uuid4()}"
        return evaluation, action, decision, decision_id

    def _clamp_ttl(self, ttl_seconds: int | None) -> int:
        if ttl_seconds is None:
            return self._config.default_capability_ttl_seconds
        return max(1, min(int(ttl_seconds), self._config.max_capability_ttl_seconds))

    @staticmethod
    def _warnings(
        assessment: FilesystemPreflightAssessment, evaluation: EvaluationResult
    ) -> tuple[str, ...]:
        return tuple(assessment.warnings) + tuple(
            evaluation.decision_result.reasons
        )

    # --- audit helpers ---
    def _audit_preflight_rejected(
        self, request: FilesystemActionRequest, actor: ActorIdentity,
        exc: GuardedFilesystemError,
    ) -> None:
        metadata = {
            "audit_schema_version": "1.0",
            "actor": actor.to_dict(),
            "stage": "preflight",
            "operation": request.operation.value,
            "requested_path": _safe_len(request.path),
            "failure_code": exc.code,
        }
        self._commit_event(
            "guarded_fs_preflight_rejected", actor, metadata, decision=None
        )

    def _audit_evaluated(  # pylint: disable=too-many-arguments
        self, assessment: FilesystemPreflightAssessment, actor: ActorIdentity,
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
        self._commit_event("guarded_fs_evaluated", actor, metadata, decision.value)

    def _audit_stage(  # pylint: disable=too-many-arguments
        self, assessment: FilesystemPreflightAssessment, actor: ActorIdentity,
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
            self._conn,
            event_type=event_type,
            actor_type=_audit_actor_type(actor),
            actor_id=actor.actor_id,
            action_id=None,
            decision=decision,
            metadata=metadata,
        )
        self._conn.commit()


def _safe_len(path: str) -> str:
    """Return a length-bounded, non-echoing marker for a requested path.

    The audit records the operation and failure code but never the raw path text
    for a rejected request (it may be attacker-controlled); only its length is
    kept for correlation.
    """
    return f"<path len={len(path)}>"
