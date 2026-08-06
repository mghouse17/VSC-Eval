"""GuardedFilesystem facade — the agent-facing entry point (D3, D9, D10, D14).

A thin, typed front door onto :class:`~voscus.agent_runtime.AgentRuntime`. The
facade owns the connector-level audit trail and the guarded-files exception
contract; the runtime owns the pipeline (preflight → canonical Action +
ConnectorObservation → ``evaluate_action`` → persisted decision → execution
reporting → connector executor). There is exactly one orchestrator, so a caller
cannot reach the executor by a route the governed path does not control.

Decision semantics (R23): ALLOW executes; WARN executes and returns/records
warnings; BLOCK never executes; ESCALATE raises ``AuthorizationRequiredError``
carrying the **persisted** ``approval_id``. Credential reads and other
structural conditions are refused before evaluation.

Approval (audit Gate 1 items 1-3)
---------------------------------
There is no ``authorize()`` method and no ``capability=`` argument, and their
absence is the point:

* ``authorize(approver=...)`` minted an approver capability from an identity the
  caller chose, so an agent could nominate itself and execute its own ESCALATE;
* ``capability=`` short-circuited straight to the executor, skipping preflight,
  policy and audit for any caller holding a capability object.

The supported flow is: call → ``ESCALATE`` → ``AuthorizationRequiredError``
carrying ``approval_id`` → an operator approves through the authenticated API →
the caller re-invokes the **same** operation with ``approval_id=``. Authority
comes only from that persisted, authenticated, approved record.

A refused ``approval_id`` raises a
:class:`~voscus.approvals.authorization.ApprovalAuthorizationError` subclass —
deliberately NOT flattened into a ``GuardedFilesystemError``. The reason an
approval may not be spent (not approved, wrong binding, self-asserted reviewer,
conditioned, stale policy, expired, already consumed) belongs to the approval,
not to the filesystem, and a caller acts on those differently. This is the one
documented exception to "every public failure is a ``GuardedFilesystemError``".
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from typing import Any, Callable

from voscus.db.execution_service import ExecutionService
from voscus.db.service import DatabaseService
from voscus.retry_policy import retry_policy_from_config
from voscus.db.store import append_audit_event
from voscus.policy_provider import PolicyProvider
from voscus.guarded_files.authorization import CapabilityRegistry
from voscus.guarded_files.config import GuardedFilesystemConfig
from voscus.guarded_files.errors import (
    AuthorizationRequiredError,
    GuardedFilesystemError,
    OperationBlockedError,
)
from voscus.guarded_files.git_inspector import GitInspector
from voscus.guarded_files.models import (
    ActorIdentity,
    FilesystemActionRequest,
    FilesystemDeleteResult,
    FilesystemMkdirResult,
    FilesystemMoveResult,
    FilesystemOperation,
    FilesystemReadResult,
    FilesystemRenameResult,
    FilesystemResult,
    FilesystemWriteResult,
)

__all__ = ["GuardedFilesystem"]

_VALID_ACTOR_TYPES = frozenset({"agent", "human", "system", "admin"})


def _audit_actor_type(actor: ActorIdentity) -> str:
    return actor.actor_type if actor.actor_type in _VALID_ACTOR_TYPES else "system"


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
        self._driver: Any = None

    # --- public operations ---
    def read(  # pylint: disable=too-many-arguments
        self, path: str, *, actor: ActorIdentity, operation_key: str,
        approval_id: str | None = None, runtime_context: Any | None = None,
    ) -> FilesystemReadResult:
        """Guarded ``guarded_files.read``."""
        request = FilesystemActionRequest(
            operation=FilesystemOperation.READ, path=path
        )
        return self._run(  # type: ignore[return-value]
            request, actor, operation_key, approval_id, runtime_context
        )

    def write(  # pylint: disable=too-many-arguments
        self, path: str, content: bytes | str, *, actor: ActorIdentity,
        operation_key: str,
        overwrite: bool = False, create_parents: bool = False,
        approval_id: str | None = None, runtime_context: Any | None = None,
    ) -> FilesystemWriteResult:
        """Guarded ``guarded_files.write``."""
        request = FilesystemActionRequest(
            operation=FilesystemOperation.WRITE, path=path, content=content,
            overwrite=overwrite, create_parents=create_parents,
        )
        return self._run(  # type: ignore[return-value]
            request, actor, operation_key, approval_id, runtime_context
        )

    def delete(  # pylint: disable=too-many-arguments
        self, path: str, *, actor: ActorIdentity, operation_key: str,
        recursive: bool = False,
        approval_id: str | None = None, runtime_context: Any | None = None,
    ) -> FilesystemDeleteResult:
        """Guarded ``guarded_files.delete``."""
        request = FilesystemActionRequest(
            operation=FilesystemOperation.DELETE, path=path, recursive=recursive
        )
        return self._run(  # type: ignore[return-value]
            request, actor, operation_key, approval_id, runtime_context
        )

    def mkdir(  # pylint: disable=too-many-arguments
        self, path: str, *, actor: ActorIdentity, operation_key: str,
        create_parents: bool = False,
        approval_id: str | None = None, runtime_context: Any | None = None,
    ) -> FilesystemMkdirResult:
        """Guarded ``guarded_files.mkdir``."""
        request = FilesystemActionRequest(
            operation=FilesystemOperation.MKDIR, path=path, create_parents=create_parents
        )
        return self._run(  # type: ignore[return-value]
            request, actor, operation_key, approval_id, runtime_context
        )

    def rename(  # pylint: disable=too-many-arguments
        self, path: str, destination: str, *, actor: ActorIdentity,
        operation_key: str,
        overwrite: bool = False, create_parents: bool = False,
        approval_id: str | None = None, runtime_context: Any | None = None,
    ) -> FilesystemRenameResult:
        """Guarded ``guarded_files.rename``."""
        request = FilesystemActionRequest(
            operation=FilesystemOperation.RENAME, path=path, destination=destination,
            overwrite=overwrite, create_parents=create_parents,
        )
        return self._run(  # type: ignore[return-value]
            request, actor, operation_key, approval_id, runtime_context
        )

    def move(  # pylint: disable=too-many-arguments
        self, path: str, destination: str, *, actor: ActorIdentity,
        operation_key: str,
        overwrite: bool = False, recursive: bool = False, create_parents: bool = False,
        approval_id: str | None = None, runtime_context: Any | None = None,
    ) -> FilesystemMoveResult:
        """Guarded ``guarded_files.move``."""
        request = FilesystemActionRequest(
            operation=FilesystemOperation.MOVE, path=path, destination=destination,
            overwrite=overwrite, recursive=recursive, create_parents=create_parents,
        )
        return self._run(  # type: ignore[return-value]
            request, actor, operation_key, approval_id, runtime_context
        )

    # --- pipeline ---
    def _runtime(self) -> tuple[Any, Any]:
        """Build (and cache) the runtime + connector adapter over this connection.

        The ``agent_runtime`` import is deliberately inside the method:
        ``agent_runtime.connectors`` imports this module, so a module-level
        import would be circular.
        """
        if self._driver is None:
            from voscus.agent_runtime import (  # noqa: PLC0415  pylint: disable=import-outside-toplevel
                AgentRuntime,
                FilesystemRuntimeConnector,
            )

            connector = FilesystemRuntimeConnector(
                self._config, policy_provider=self._policy_provider,
                registry=self._registry, git_inspector=self._git, clock=self._clock,
            )
            runtime = AgentRuntime(
                DatabaseService(self._conn), ExecutionService(self._conn),
                retry_policy=retry_policy_from_config(),
            )
            self._driver = (runtime, connector)
        return self._driver

    def _run(  # pylint: disable=too-many-arguments,too-many-locals
        self,
        request: FilesystemActionRequest,
        actor: ActorIdentity,
        operation_key: str,
        approval_id: str | None,
        runtime_context: Any | None,
    ) -> FilesystemResult:
        from voscus.agent_runtime import (  # noqa: PLC0415  pylint: disable=import-outside-toplevel
            ApprovalPendingError,
            EvaluatedStage,
            ExecutionBlockedError,
            RuntimeContext,
        )

        runtime, connector = self._runtime()
        # Whether the decision point was reached. A guarded-files error raised
        # before it came from preflight (which this facade audits); one raised
        # after came from the executor (which audits itself).
        reached: list[EvaluatedStage] = []

        def _on_evaluated(stage: EvaluatedStage) -> None:
            reached.append(stage)
            self._audit_evaluated(stage, actor)

        try:
            result = runtime.execute(
                connector, request, runtime_context or RuntimeContext(actor=actor),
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
                exc.assessment, actor, "guarded_fs_blocked", "BLOCK",
                {"decision_id": exc.decision_id},
                action_id=exc.action_id, decision_id=exc.decision_id,
            )
            raise OperationBlockedError() from exc
        except ApprovalPendingError as exc:
            self._audit_stage(
                exc.assessment, actor, "guarded_fs_authorization_required", "ESCALATE",
                {"decision_id": exc.decision_id, "approval_id": exc.approval_id},
                action_id=exc.action_id, decision_id=exc.decision_id,
                escalation_id=exc.approval_id,
            )
            raise AuthorizationRequiredError(
                assessment=exc.assessment, approval_id=exc.approval_id
            ) from exc
        except GuardedFilesystemError as exc:
            if not reached:
                self._audit_preflight_rejected(request, actor, exc)
            raise
        return result.connector_result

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

    def _audit_evaluated(self, stage: Any, actor: ActorIdentity) -> None:
        metadata = {
            "audit_schema_version": "1.0",
            "actor": actor.to_dict(),
            "stage": "evaluated",
            "decision": stage.decision,
            "decision_id": stage.decision_id,
            "action_id": stage.action_id,
            "resumed": stage.resumed,
            "triggered_rules": list(stage.evaluation.decision_result.triggered_rules),
            **stage.assessment.to_audit_metadata(),
        }
        self._commit_event(
            "guarded_fs_evaluated", actor, metadata, stage.decision,
            action_id=stage.action_id, decision_id=stage.decision_id,
        )

    def _audit_stage(  # pylint: disable=too-many-arguments
        self, assessment: Any, actor: ActorIdentity,
        event_type: str, decision: str, extra: dict[str, object],
        *, action_id: str | None = None, decision_id: str | None = None,
        escalation_id: str | None = None,
    ) -> None:
        metadata = {
            "audit_schema_version": "1.0",
            "actor": actor.to_dict(),
            "decision": decision,
            **extra,
            **(assessment.to_audit_metadata() if assessment is not None else {}),
        }
        self._commit_event(
            event_type, actor, metadata, decision, action_id=action_id,
            decision_id=decision_id, escalation_id=escalation_id,
        )

    def _commit_event(  # pylint: disable=too-many-arguments
        self, event_type: str, actor: ActorIdentity, metadata: dict[str, object],
        decision: str | None, *, action_id: str | None = None,
        decision_id: str | None = None, escalation_id: str | None = None,
    ) -> None:
        """Append one connector-level audit event with REAL linkage.

        These ids used to be passed as ``action_id=None`` and duplicated into
        metadata_json, which cannot be joined or indexed — the audit's "weak
        audit linkage" finding. Only the preflight-rejection event legitimately
        has no action: it fires before normalization, so no canonical action
        exists yet (see voscus.db.audit_linkage.AUDIT_LINKAGE).
        """
        append_audit_event(
            self._conn,
            event_type=event_type,
            actor_type=_audit_actor_type(actor),
            actor_id=actor.actor_id,
            action_id=action_id,
            decision_id=decision_id,
            escalation_id=escalation_id,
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
