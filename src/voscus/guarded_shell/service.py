"""GuardedShell facade — the agent-facing entry point (D7, D8, D11, S1).

A thin, typed front door onto :class:`~voscus.agent_runtime.AgentRuntime`. The
facade owns the connector-level audit trail and the guarded-shell exception
contract; the runtime owns the pipeline (preflight → canonical Action +
ConnectorObservation → ``evaluate_action`` → persisted decision → execution
reporting → connector executor). There is exactly one orchestrator, so a caller
cannot reach the executor by a route the governed path does not control. The
public interface stays argv-only (no raw command string, S1).

Approval (audit Gate 1 items 1-3)
---------------------------------
There is no ``authorize()`` method and no ``capability=`` argument. The
supported flow is: call → ``ESCALATE`` → ``AuthorizationRequiredError`` carrying
the persisted ``approval_id`` → an operator approves through the authenticated
API → the caller re-invokes the **same** command with ``approval_id=``. See
``voscus.guarded_files.service`` for why both were removed, and for why a
refused ``approval_id`` raises an ``ApprovalAuthorizationError`` subclass rather
than a ``GuardedShellError``.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from typing import Any, Callable, Mapping, Sequence

from voscus.capabilities import ActorIdentity
from voscus.db.execution_service import ExecutionService
from voscus.db.service import DatabaseService
from voscus.retry_policy import retry_policy_from_config
from voscus.db.store import append_audit_event
from voscus.policy_provider import PolicyProvider
from voscus.guarded_files.git_inspector import GitInspector
from voscus.guarded_shell.authorization import CapabilityRegistry
from voscus.guarded_shell.config import GuardedShellConfig
from voscus.guarded_shell.errors import (
    AuthorizationRequiredError,
    GuardedShellError,
    OperationBlockedError,
)
from voscus.guarded_shell.models import (
    NetworkDeclaration,
    ShellActionRequest,
    ShellExecutionResult,
    StdinPolicy,
)

__all__ = ["GuardedShell"]

_VALID_ACTOR_TYPES = frozenset({"agent", "human", "system", "admin"})


def _audit_actor_type(actor: ActorIdentity) -> str:
    return actor.actor_type if actor.actor_type in _VALID_ACTOR_TYPES else "system"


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
        self._driver: Any = None

    def run(  # pylint: disable=too-many-arguments
        self,
        executable: str,
        arguments: Sequence[str] = (),
        *,
        actor: ActorIdentity,
        operation_key: str,
        working_directory: str = ".",
        environment: Mapping[str, str] | None = None,
        timeout_seconds: float | None = None,
        declared_paths: Sequence[str] = (),
        declared_network: NetworkDeclaration | None = None,
        stdin_policy: StdinPolicy | None = None,
        approval_id: str | None = None,
        runtime_context: Any | None = None,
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
        return self._run(request, actor, operation_key, approval_id, runtime_context)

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
                ShellRuntimeConnector,
            )

            connector = ShellRuntimeConnector(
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
        request: ShellActionRequest,
        actor: ActorIdentity,
        operation_key: str,
        approval_id: str | None,
        runtime_context: Any | None,
    ) -> ShellExecutionResult:
        from voscus.agent_runtime import (  # noqa: PLC0415  pylint: disable=import-outside-toplevel
            ApprovalPendingError,
            EvaluatedStage,
            ExecutionBlockedError,
            RuntimeContext,
        )

        runtime, connector = self._runtime()
        # Whether the decision point was reached. A guarded-shell error raised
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
                exc.assessment, actor, "guarded_shell_blocked", "BLOCK",
                {"decision_id": exc.decision_id},
                action_id=exc.action_id, decision_id=exc.decision_id,
            )
            raise OperationBlockedError() from exc
        except ApprovalPendingError as exc:
            self._audit_stage(
                exc.assessment, actor, "guarded_shell_authorization_required",
                "ESCALATE",
                {"decision_id": exc.decision_id, "approval_id": exc.approval_id},
                action_id=exc.action_id, decision_id=exc.decision_id,
                escalation_id=exc.approval_id,
            )
            raise AuthorizationRequiredError(
                assessment=exc.assessment, approval_id=exc.approval_id
            ) from exc
        except GuardedShellError as exc:
            if not reached:
                self._audit_preflight_rejected(request, actor, exc)
            raise
        return result.connector_result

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
            "guarded_shell_evaluated", actor, metadata, stage.decision,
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
        audit linkage" finding. Only preflight rejection legitimately has no
        action: it fires before normalization (see
        voscus.db.audit_linkage.AUDIT_LINKAGE).
        """

        append_audit_event(
            self._conn, event_type=event_type, actor_type=_audit_actor_type(actor),
            actor_id=actor.actor_id, action_id=action_id, decision_id=decision_id,
            escalation_id=escalation_id, decision=decision, metadata=metadata,
        )
        self._conn.commit()
