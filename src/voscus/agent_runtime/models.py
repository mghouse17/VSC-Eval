"""Runtime value objects: correlation context and the governed-action result (D5, D6)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from voscus.capabilities import ActorIdentity
from voscus.domain_model.enums import ExecutionStatus

__all__ = ["RuntimeContext", "EvaluatedStage", "AgentActionResult"]


@dataclass(frozen=True, kw_only=True)
class RuntimeContext:
    """Correlation (not authorization) carried into each governed operation (D6).

    Nested operations inherit only the actor and the correlation ids; every
    operation still receives its own fresh request/action/decision/execution ids
    and its own single-use capability. ``session_id``/``run_id`` reuse the domain
    correlation model — when set they must be UUIDs referencing existing
    ``sessions``/``runs`` rows (the runtime does not provision them); leave them
    ``None`` unless the caller already manages that hierarchy.
    """

    actor: ActorIdentity
    project_id: str | None = None
    session_id: str | None = None
    run_id: str | None = None


@dataclass(frozen=True, kw_only=True)
class EvaluatedStage:
    """What the runtime observed at the decision point, before the branch.

    Handed to ``AgentRuntime.execute``'s optional ``on_evaluated`` callback so a
    connector facade can emit its own connector-level audit event (the
    ``guarded_fs_evaluated`` family) for EVERY decision, including the BLOCK and
    ESCALATE paths that raise. The runtime stays connector-agnostic: it decides
    nothing here and only reports what it already computed.

    ``assessment`` and ``evaluation`` are the connector's own objects, passed
    back untouched.
    """

    assessment: Any
    evaluation: Any
    action_id: str
    decision_id: str
    decision: str
    resumed: bool = False


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class AgentActionResult:
    """Outcome of one governed operation, linking every stage of the lifecycle.

    Carries the full id set so a caller (and the audit reader) can traverse
    decision → approval → execution → connector result unambiguously.
    """

    connector: str
    decision: str
    request_id: str
    action_id: str
    decision_id: str
    approval_id: str | None
    execution_id: str
    capability_id: str
    execution_status: ExecutionStatus
    warnings: tuple[str, ...] = ()
    connector_result: Any = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation (never raw output/secrets)."""
        result = self.connector_result
        connector_dict = result.to_dict() if hasattr(result, "to_dict") else None
        return {
            "connector": self.connector,
            "decision": self.decision,
            "request_id": self.request_id,
            "action_id": self.action_id,
            "decision_id": self.decision_id,
            "approval_id": self.approval_id,
            "execution_id": self.execution_id,
            "capability_id": self.capability_id,
            "execution_status": self.execution_status.value,
            "warnings": list(self.warnings),
            "connector_result": connector_dict,
        }
