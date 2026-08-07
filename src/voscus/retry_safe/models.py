"""Inert, runtime-validated inputs and outputs for the retry-safe boundary.

Annotations are not enforcement. A frozen dataclass annotated ``str | None`` can
still be constructed with an arbitrary object, subclassed, or given a callable
field value — any of which would smuggle behaviour into a region that must be
incapable of producing an external effect. So every field is checked at runtime
with ``type(value) is <expected>`` (not ``isinstance``, so a ``bool`` cannot pass
as an ``int`` and no subclass can pass as its base), callables are refused
outright, and string fields are length-bounded.

The ``sqlite3.Connection`` handed to an operation is the single explicitly
trusted behaviour-bearing input. Everything else crossing this boundary is data.
"""

from __future__ import annotations

from dataclasses import dataclass, fields
from typing import Any

__all__ = [
    "ApprovalClaim",
    "ApprovalClaimRequest",
    "ExecutionClaim",
    "ExecutionClaimRequest",
    "RetryPolicy",
]

# Generous but finite. Identifiers and keys are far shorter; the bound exists so
# an unbounded value cannot be carried into audit metadata or a ledger row.
_MAX_TEXT = 512


def _require_exact(value: Any, expected: type, field: str) -> None:
    """Fail unless ``value`` is exactly ``expected`` — never a subclass."""
    if callable(value):
        raise TypeError(f"{field} must not be callable")
    if type(value) is not expected:  # pylint: disable=unidiomatic-typecheck
        raise TypeError(
            f"{field} must be exactly {expected.__name__}, got {type(value).__name__}"
        )
    if expected is str and len(value) > _MAX_TEXT:
        raise ValueError(f"{field} exceeds {_MAX_TEXT} characters")


def _require_optional_text(value: Any, field: str) -> None:
    if value is None:
        return
    _require_exact(value, str, field)


def _reject_callables(instance: Any) -> None:
    """No field may carry behaviour, whatever its declared type."""
    for spec in fields(instance):
        if callable(getattr(instance, spec.name)):
            raise TypeError(f"{spec.name} must not be callable")


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    """A bounded retry budget. Data only — never a callable seam.

    Constructed at the composition boundary from configuration and passed in
    explicitly; ``voscus.retry_safe`` never reads configuration itself, so no
    attempt can trigger secret materialization by importing it.
    """

    max_retries: int
    base_delay_ms: int

    def __post_init__(self) -> None:
        _require_exact(self.max_retries, int, "max_retries")
        _require_exact(self.base_delay_ms, int, "base_delay_ms")
        if self.max_retries < 0:
            raise ValueError("max_retries must not be negative")
        if self.base_delay_ms < 0:
            raise ValueError("base_delay_ms must not be negative")


@dataclass(frozen=True, slots=True)
# pylint: disable-next=too-many-instance-attributes
class ExecutionClaimRequest:
    """Everything the execution claim needs, reduced to scalars.

    Deliberately carries no connector, capability, actor or context object: the
    caller resolves those to identifiers before crossing the boundary, so nothing
    reachable from a retried attempt can dispatch.
    """

    action_id: str
    decision_id: str
    executor_type: str
    executor_id: str
    request_id: str
    operation_key: str
    connector_name: str
    capability_id: str
    operation_id: str
    actor_id: str
    approval_id: str | None = None
    session_id: str | None = None
    run_id: str | None = None
    project_id: str | None = None

    def __post_init__(self) -> None:
        for name in (
            "action_id", "decision_id", "executor_type", "executor_id",
            "request_id", "operation_key", "connector_name", "capability_id",
            "operation_id", "actor_id",
        ):
            _require_exact(getattr(self, name), str, name)
        for name in ("approval_id", "session_id", "run_id", "project_id"):
            _require_optional_text(getattr(self, name), name)
        _reject_callables(self)


@dataclass(frozen=True, slots=True)
class ApprovalClaimRequest:
    """An execution claim plus the approval it atomically spends."""

    execution: ExecutionClaimRequest
    active_policy_version: str

    def __post_init__(self) -> None:
        _require_exact(self.execution, ExecutionClaimRequest, "execution")
        _require_exact(self.active_policy_version, str, "active_policy_version")
        if self.execution.approval_id is None:
            raise ValueError("an approval claim requires approval_id")
        _reject_callables(self)


@dataclass(frozen=True, slots=True)
class ExecutionClaim:
    """The identity of a claimed execution, and whether it was replayed."""

    execution_id: str
    replayed: bool


@dataclass(frozen=True, slots=True)
class ApprovalClaim:
    """A claimed execution and the approval consumed with it.

    ``consumed`` is an unforgeable ``ConsumedApproval`` value object; the caller
    needs it to mint a capability *after* the transaction commits.
    """

    execution_id: str
    consumed: Any
