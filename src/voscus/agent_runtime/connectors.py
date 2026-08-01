"""Runtime connector adapters (D1, M1).

Each adapter is the connector's runtime-facing surface: it exposes the connector's
preflight/decision/execution primitives and **owns capability issuance** (the
runtime never mints a capability itself). Adapters reuse each connector's shared
``CapabilityRegistry``, ``_policy_digest``, config, and executor — no facade
changes. The runtime is connector-agnostic and drives them through the
``RuntimeConnector`` protocol.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Callable, Protocol

from voscus.approvals.authorization import ConsumedApproval
from voscus.capabilities import ActorIdentity, CapabilityRegistry, ExecutionCapability
from voscus.domain_model.enums import ExecutionStatus
from voscus.engine.action_schema import Action
from voscus.engine.connector_observation import ConnectorObservation
from voscus.engine.orchestrator import EvaluationResult, evaluate_action
from voscus.engine.policy_engine import PolicySet
from voscus.engine.provenance import CONNECTOR_OBSERVED
from voscus.policy_provider import PolicyProvider

from voscus.guarded_files import normalizer as fs_normalizer
from voscus.guarded_files import preflight as fs_preflight
from voscus.guarded_files.authorization import CapabilityRegistry as FsRegistry
from voscus.guarded_files.config import GuardedFilesystemConfig
from voscus.guarded_files.executor import FilesystemExecutor
from voscus.guarded_files.git_inspector import GitInspector
from voscus.guarded_files.models import AuditOutcome
from voscus.guarded_files.service import _policy_digest as fs_policy_digest

from voscus.guarded_shell import normalizer as sh_normalizer
from voscus.guarded_shell import preflight as sh_preflight
from voscus.guarded_shell.authorization import CapabilityRegistry as ShRegistry
from voscus.guarded_shell.config import GuardedShellConfig
from voscus.guarded_shell.executor import ShellExecutor
from voscus.guarded_shell.models import ShellPublicOutcome
from voscus.guarded_shell.service import _policy_digest as sh_policy_digest

__all__ = [
    "RuntimeConnector",
    "FilesystemRuntimeConnector",
    "ShellRuntimeConnector",
]


class RuntimeConnector(Protocol):
    """The runtime's view of a guarded connector (capability-owning)."""

    name: str

    def assess(self, request: Any, actor: ActorIdentity) -> Any:
        """Side-effect-free preflight → consolidated assessment."""

    def build_and_evaluate(self, assessment: Any) -> tuple[Action, EvaluationResult]:
        """Build the canonical Action + observation and evaluate the decision."""

    def issue_engine_capability(
        self, assessment: Any, evaluation: EvaluationResult, *, action_id: str, decision_id: str
    ) -> ExecutionCapability:
        """Mint an engine-issued capability for an ALLOW/WARN decision."""

    def issue_approver_capability(  # pylint: disable=too-many-arguments
        self, assessment: Any, evaluation: EvaluationResult, *,
        action_id: str, decision_id: str, consumed_approval: ConsumedApproval,
    ) -> ExecutionCapability:
        """Mint an approver-issued capability for a CONSUMED persisted approval.

        Takes a ``ConsumedApproval`` rather than an ``ActorIdentity``: an
        approver capability may exist only where a persisted, authenticated,
        approved record was verified and spent. A raw identity cannot reach
        this path, which is what makes self-approval unrepresentable rather
        than merely checked (audit Gate 1 items 1-2).
        """

    def execute(
        self, request: Any, capability: ExecutionCapability, actor: ActorIdentity, conn: Any
    ) -> Any:
        """Execute the operation with the capability (connector executor)."""

    def outcome(self, result: Any) -> ExecutionStatus:
        """Map the connector result to a terminal ExecutionStatus."""

    @staticmethod
    def capability_ids(capability: ExecutionCapability) -> tuple[str, str]:
        """Return (capability_id, operation_id)."""


class _BaseAdapter:  # pylint: disable=too-many-instance-attributes
    """Shared issuance/plumbing for the concrete adapters."""

    name: str = "connector"

    def __init__(  # pylint: disable=too-many-arguments
        self,
        *,
        config: Any,
        policy_provider: PolicyProvider,
        registry: CapabilityRegistry,
        executor: Any,
        git_inspector: GitInspector,
        preflight_assess: Callable[..., Any],
        build_action: Callable[[Any], tuple[Action, ConnectorObservation]],
        policy_digest: Callable[[PolicySet], str],
    ) -> None:
        self._config = config
        self._policy_provider = policy_provider
        self._registry = registry
        self._executor = executor
        self._git = git_inspector
        self._preflight_assess = preflight_assess
        self._build_action = build_action
        self._policy_digest = policy_digest

    def assess(self, request: Any, actor: ActorIdentity) -> Any:
        return self._preflight_assess(request, actor, self._config, git_inspector=self._git)

    def build_and_evaluate(self, assessment: Any) -> tuple[Action, EvaluationResult]:
        action, observation = self._build_action(assessment)
        evaluation = evaluate_action(
            action=action, policy_set=self._policy_provider.get(),
            observation=observation, facts_source=CONNECTOR_OBSERVED,
        )
        return action, evaluation

    def issue_engine_capability(
        self, assessment: Any, evaluation: EvaluationResult, *, action_id: str, decision_id: str
    ) -> ExecutionCapability:
        return self._issue(assessment, evaluation, action_id=action_id,
                           decision_id=decision_id, consumed_approval=None)

    def issue_approver_capability(  # pylint: disable=too-many-arguments
        self, assessment: Any, evaluation: EvaluationResult, *,
        action_id: str, decision_id: str, consumed_approval: ConsumedApproval,
    ) -> ExecutionCapability:
        return self._issue(assessment, evaluation, action_id=action_id,
                           decision_id=decision_id, consumed_approval=consumed_approval)

    def _issue(  # pylint: disable=too-many-arguments
        self, assessment: Any, evaluation: EvaluationResult, *,
        action_id: str, decision_id: str,
        consumed_approval: ConsumedApproval | None,
    ) -> ExecutionCapability:
        policy_set = self._policy_provider.get()
        common = {
            "request_fingerprint": assessment.request_fingerprint,
            "assessment_fingerprint": assessment.assessment_fingerprint,
            "action_id": action_id,
            "decision_id": decision_id,
            "decision": evaluation.decision_result.decision.value,
            "policy_version": policy_set.policy_version,
            "policy_digest": self._policy_digest(policy_set),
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
        self, request: Any, capability: ExecutionCapability, actor: ActorIdentity, conn: Any
    ) -> Any:
        return self._executor.execute(
            request, capability, actor=actor, conn=conn, git_inspector=self._git
        )

    @staticmethod
    def capability_ids(capability: ExecutionCapability) -> tuple[str, str]:
        return capability.capability_id, capability.operation_id


class FilesystemRuntimeConnector(_BaseAdapter):
    """Runtime adapter over ``voscus.guarded_files``."""

    name = "guarded_files"

    def __init__(  # pylint: disable=too-many-arguments
        self, config: GuardedFilesystemConfig, *,
        policy_provider: PolicyProvider | None = None,
        registry: CapabilityRegistry | None = None,
        git_inspector: GitInspector | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        clock = clock or (lambda: datetime.now(UTC))
        reg = registry or FsRegistry(clock=clock)
        super().__init__(
            config=config,
            policy_provider=policy_provider or PolicyProvider.from_file(config.policy_path),
            registry=reg,
            executor=FilesystemExecutor(config, reg, clock=clock),
            git_inspector=git_inspector or GitInspector(),
            preflight_assess=fs_preflight.assess,
            build_action=fs_normalizer.build_action_and_observation,
            policy_digest=fs_policy_digest,
        )

    # A returned guarded_files result means the executor did not raise; its
    # audit_outcome distinguishes a persisted change from one reverted (audit
    # failure recovery) or left in an uncertain state.
    _FS_OUTCOMES = {
        AuditOutcome.SUCCEEDED: ExecutionStatus.SUCCEEDED,
        AuditOutcome.SUCCEEDED_AUDIT_FAILED: ExecutionStatus.SUCCEEDED,
        AuditOutcome.MUTATION_RECOVERED_AFTER_AUDIT_FAILURE: ExecutionStatus.FAILED,
        AuditOutcome.STATE_UNKNOWN: ExecutionStatus.UNKNOWN,
    }

    def outcome(self, result: Any) -> ExecutionStatus:
        return self._FS_OUTCOMES.get(result.audit_outcome, ExecutionStatus.UNKNOWN)


class ShellRuntimeConnector(_BaseAdapter):
    """Runtime adapter over ``voscus.guarded_shell``."""

    name = "guarded_shell"

    def __init__(  # pylint: disable=too-many-arguments
        self, config: GuardedShellConfig, *,
        policy_provider: PolicyProvider | None = None,
        registry: CapabilityRegistry | None = None,
        git_inspector: GitInspector | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        clock = clock or (lambda: datetime.now(UTC))
        reg = registry or ShRegistry(clock=clock)
        super().__init__(
            config=config,
            policy_provider=policy_provider or PolicyProvider.from_file(config.policy_path),
            registry=reg,
            executor=ShellExecutor(config, reg, clock=clock),
            git_inspector=git_inspector or GitInspector(),
            preflight_assess=sh_preflight.assess,
            build_action=sh_normalizer.build_action_and_observation,
            policy_digest=sh_policy_digest,
        )

    _SH_OUTCOMES = {
        ShellPublicOutcome.SUCCEEDED: ExecutionStatus.SUCCEEDED,
        ShellPublicOutcome.FAILED: ExecutionStatus.FAILED,
        ShellPublicOutcome.TIMED_OUT: ExecutionStatus.TIMED_OUT,
        ShellPublicOutcome.NOT_EXECUTED: ExecutionStatus.FAILED,
        # The command may have run but its audit is incomplete → reconcilable.
        ShellPublicOutcome.AUDIT_INCOMPLETE: ExecutionStatus.UNKNOWN,
    }

    def outcome(self, result: Any) -> ExecutionStatus:
        return self._SH_OUTCOMES.get(result.public_outcome, ExecutionStatus.UNKNOWN)
