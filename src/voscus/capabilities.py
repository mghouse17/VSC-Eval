"""Shared, governance-neutral execution capability + registry.

Extracted from ``voscus.guarded_files.authorization`` so both the guarded
filesystem and guarded shell capabilities use ONE capability mechanism (no
duplicate approval systems). A capability is an unforgeable, single-use
authorization to execute one exact operation; it binds both fingerprints plus the
decision/policy identity and can be minted only by ``CapabilityRegistry``.

The registry is parameterized by the concrete capability class and the exact
exception types it raises, so each caller keeps its own public exception contract
(``guarded_files`` continues to mint ``FilesystemExecutionCapability`` and raise
its ``GuardedFilesystemError``-based auth errors unchanged).

Lifecycle is an atomic ``issued → claimed → consumed`` under a lock; persistence
across process restarts is out of scope (process-local objects).
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Callable, ClassVar, Protocol
from uuid import uuid4

__all__ = [
    "CapabilityError",
    "CapabilityMismatchError",
    "CapabilityExpiredError",
    "CapabilityAlreadyUsedError",
    "InvalidActorError",
    "CapabilityErrorTypes",
    "ActorIdentity",
    "ExecutionCapability",
    "CapabilityRegistry",
    "ConsumedApprovalProtocol",
]

# Module-private minting token. Held only by CapabilityRegistry; external code
# cannot construct a capability because it cannot supply this object.
_CONSTRUCTION_TOKEN = object()

_ENGINE_ISSUER = "engine"
_STATE_ISSUED = "issued"
_STATE_CLAIMED = "claimed"
_STATE_CONSUMED = "consumed"
_VALID_ACTOR_TYPES = frozenset({"agent", "human", "system", "admin"})


class CapabilityError(ValueError):
    """Base class for capability errors.

    Mirrors the ``(public_message, *, detail)`` shape used across the codebase so
    caller-specific subclasses (e.g. guarded_files auth errors) keep an identical
    constructor, ``code``, and ``public_message`` contract.
    """

    code: str = "capability_error"
    _default_message = "The capability operation could not be completed."

    def __init__(
        self, public_message: str | None = None, *, detail: str | None = None
    ) -> None:
        self.public_message = public_message or self._default_message
        self.detail = detail
        super().__init__(self.public_message)


class CapabilityMismatchError(CapabilityError):
    """A capability does not match the operation, or was forged."""

    code = "capability_mismatch"
    _default_message = "The authorization does not match this operation."


class CapabilityExpiredError(CapabilityError):
    """A capability's time-to-live has elapsed."""

    code = "capability_expired"
    _default_message = "The authorization has expired."


class CapabilityAlreadyUsedError(CapabilityError):
    """A single-use capability was already claimed or consumed."""

    code = "capability_already_used"
    _default_message = "The authorization has already been used."


class InvalidActorError(CapabilityError):
    """An actor/approver identity is invalid."""

    code = "invalid_actor"
    _default_message = "The actor identity is invalid."


class ConsumedApprovalProtocol(Protocol):
    """The shape ``issue_approver`` needs from a consumed approval.

    Declared structurally so this module does not import
    ``voscus.approvals.authorization``, which would invert the layering — the
    approvals package builds on capabilities, not the reverse. The only real
    implementation is ``ConsumedApproval``, which cannot be constructed outside
    its own module.
    """

    @property
    def approval_id(self) -> str: ...

    @property
    def reviewer(self) -> str: ...

    @property
    def capability_id(self) -> str: ...


@dataclass(frozen=True)
class CapabilityErrorTypes:
    """The exact exception classes a registry raises (per-caller contract)."""

    mismatch: type[CapabilityError] = CapabilityMismatchError
    expired: type[CapabilityError] = CapabilityExpiredError
    already_used: type[CapabilityError] = CapabilityAlreadyUsedError


@dataclass(frozen=True, kw_only=True)
class ActorIdentity:
    """Normalized internal identity for an actor or approver.

    The agent-facing surface cannot fabricate an approver by passing a bare
    string: approver capabilities are minted only through a trusted ``authorize``
    path, which stamps a validated ActorIdentity.
    """

    actor_type: str
    actor_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.actor_type, str) or not self.actor_type.strip():
            raise InvalidActorError(detail="actor_type must be a non-empty string")
        if not isinstance(self.actor_id, str) or not self.actor_id.strip():
            raise InvalidActorError(detail="actor_id must be a non-empty string")

    def to_dict(self) -> dict[str, str]:
        """Return a JSON-compatible representation."""
        return {"actor_type": self.actor_type, "actor_id": self.actor_id}


class ExecutionCapability:
    """An unforgeable, single-use authorization to execute one exact operation.

    Subclasses may override ``_construction_error`` so a forged direct
    construction raises the caller's own exception type.
    """

    # Slots are populated via object.__setattr__ (immutability), which pylint's
    # static analysis does not associate with the declared __slots__.
    # pylint: disable=no-member

    _construction_error: ClassVar[type[CapabilityError]] = CapabilityMismatchError

    __slots__ = (
        "_capability_id",
        "_operation_id",
        "_request_fingerprint",
        "_assessment_fingerprint",
        "_action_id",
        "_decision_id",
        "_decision",
        "_policy_version",
        "_policy_digest",
        "_issuer",
        "_approver",
        "_approval_reference",
        "_issued_at",
        "_expires_at",
        "_single_use",
        "_warnings",
    )

    def __init__(  # pylint: disable=too-many-arguments,too-many-locals
        self,
        token: object,
        *,
        capability_id: str,
        operation_id: str,
        request_fingerprint: str,
        assessment_fingerprint: str,
        action_id: str,
        decision_id: str,
        decision: str,
        policy_version: str,
        policy_digest: str,
        issuer: str,
        approver: ActorIdentity | None,
        approval_reference: str | None,
        issued_at: datetime,
        expires_at: datetime,
        warnings: tuple[str, ...],
    ) -> None:
        if token is not _CONSTRUCTION_TOKEN:
            raise type(self)._construction_error(
                detail="ExecutionCapability cannot be constructed directly"
            )
        object.__setattr__(self, "_capability_id", capability_id)
        object.__setattr__(self, "_operation_id", operation_id)
        object.__setattr__(self, "_request_fingerprint", request_fingerprint)
        object.__setattr__(self, "_assessment_fingerprint", assessment_fingerprint)
        object.__setattr__(self, "_action_id", action_id)
        object.__setattr__(self, "_decision_id", decision_id)
        object.__setattr__(self, "_decision", decision)
        object.__setattr__(self, "_policy_version", policy_version)
        object.__setattr__(self, "_policy_digest", policy_digest)
        object.__setattr__(self, "_issuer", issuer)
        object.__setattr__(self, "_approver", approver)
        object.__setattr__(self, "_approval_reference", approval_reference)
        object.__setattr__(self, "_issued_at", issued_at)
        object.__setattr__(self, "_expires_at", expires_at)
        object.__setattr__(self, "_single_use", True)
        object.__setattr__(self, "_warnings", warnings)

    def __setattr__(self, *_args: object) -> None:  # pragma: no cover - immutability
        raise AttributeError("ExecutionCapability is immutable")

    def __delattr__(self, *_args: object) -> None:  # pragma: no cover - immutability
        raise AttributeError("ExecutionCapability is immutable")

    @property
    def capability_id(self) -> str:
        return self._capability_id

    @property
    def operation_id(self) -> str:
        return self._operation_id

    @property
    def request_fingerprint(self) -> str:
        return self._request_fingerprint

    @property
    def assessment_fingerprint(self) -> str:
        return self._assessment_fingerprint

    @property
    def action_id(self) -> str:
        return self._action_id

    @property
    def decision_id(self) -> str:
        return self._decision_id

    @property
    def decision(self) -> str:
        return self._decision

    @property
    def policy_version(self) -> str:
        return self._policy_version

    @property
    def policy_digest(self) -> str:
        return self._policy_digest

    @property
    def issuer(self) -> str:
        return self._issuer

    @property
    def approver(self) -> ActorIdentity | None:
        return self._approver

    @property
    def approval_reference(self) -> str | None:
        return self._approval_reference

    @property
    def issued_at(self) -> datetime:
        return self._issued_at

    @property
    def expires_at(self) -> datetime:
        return self._expires_at

    @property
    def single_use(self) -> bool:
        return self._single_use

    @property
    def warnings(self) -> tuple[str, ...]:
        return self._warnings

    def is_expired(self, now: datetime) -> bool:
        """Whether the capability's TTL has elapsed at ``now``."""
        return now >= self._expires_at

    def audit_summary(self) -> dict[str, object]:  # pylint: disable=no-member
        """Audit-safe capability summary (no secrets)."""
        return {
            "capability_id": self._capability_id,
            "operation_id": self._operation_id,
            "action_id": self._action_id,
            "decision_id": self._decision_id,
            "decision": self._decision,
            "policy_version": self._policy_version,
            "policy_digest": self._policy_digest,
            "issuer": self._issuer,
            "approver": self._approver.to_dict() if self._approver else None,
            "approval_reference": self._approval_reference,
            "issued_at": self._issued_at.isoformat(),
            "expires_at": self._expires_at.isoformat(),
            "single_use": self._single_use,
        }


@dataclass
class _RegistryEntry:
    capability: ExecutionCapability
    state: str = field(default=_STATE_ISSUED)


class CapabilityRegistry:
    """Locked, process-local registry that mints and single-uses capabilities.

    ``capability_cls`` and ``errors`` let a caller keep its own capability type
    and exception contract while sharing this one mechanism.
    """

    def __init__(
        self,
        clock: Callable[[], datetime] | None = None,
        *,
        capability_cls: type[ExecutionCapability] = ExecutionCapability,
        errors: CapabilityErrorTypes | None = None,
    ) -> None:
        self._clock = clock or (lambda: datetime.now(UTC))
        self._capability_cls = capability_cls
        self._errors = errors or CapabilityErrorTypes()
        self._lock = threading.Lock()
        self._entries: dict[str, _RegistryEntry] = {}

    def _issue(  # pylint: disable=too-many-arguments,too-many-locals
        self,
        *,
        request_fingerprint: str,
        assessment_fingerprint: str,
        action_id: str,
        decision_id: str,
        decision: str,
        policy_version: str,
        policy_digest: str,
        issuer: str,
        approver: ActorIdentity | None,
        approval_reference: str | None,
        ttl_seconds: int,
        warnings: tuple[str, ...],
        capability_id: str | None = None,
    ) -> ExecutionCapability:
        now = self._clock()
        capability = self._capability_cls(
            _CONSTRUCTION_TOKEN,
            # An approver capability reuses the id generated BEFORE the claim
            # transaction and stamped onto the approval during consumption, so
            # escalations.authorization_capability_id, the execution metadata
            # and the capability object all name the same thing. Minting a
            # fresh id here would break that linkage silently.
            capability_id=capability_id or f"cap_{uuid4()}",
            operation_id=f"op_{uuid4()}",
            request_fingerprint=request_fingerprint,
            assessment_fingerprint=assessment_fingerprint,
            action_id=action_id,
            decision_id=decision_id,
            decision=decision,
            policy_version=policy_version,
            policy_digest=policy_digest,
            issuer=issuer,
            approver=approver,
            approval_reference=approval_reference,
            issued_at=now,
            expires_at=now + timedelta(seconds=ttl_seconds),
            warnings=warnings,
        )
        with self._lock:
            self._entries[capability.capability_id] = _RegistryEntry(capability)
        return capability

    def issue_engine(self, **kwargs: object) -> ExecutionCapability:
        """Mint an engine-issued capability for an ALLOW/WARN decision."""
        return self._issue(issuer=_ENGINE_ISSUER, approver=None, **kwargs)  # type: ignore[arg-type]

    def issue_approver(
        self, *, consumed_approval: "ConsumedApprovalProtocol", **kwargs: object
    ) -> ExecutionCapability:
        """Mint an approver-issued capability for a CONSUMED persisted approval.

        Takes proof of consumption, never a caller-supplied identity. The
        approver recorded on the capability is derived from the persisted
        approval's reviewer, so an agent cannot nominate itself: it has no way
        to obtain a ConsumedApproval (audit Gate 1 items 1-2).
        """
        approver = ActorIdentity(
            actor_type="human", actor_id=consumed_approval.reviewer
        )
        return self._issue(  # type: ignore[arg-type]
            issuer=f"approval:{consumed_approval.approval_id}",
            approver=approver,
            approval_reference=consumed_approval.approval_id,
            capability_id=consumed_approval.capability_id,
            **kwargs,
        )

    def claim(self, capability: ExecutionCapability) -> None:
        """Atomically move a capability from issued → claimed (single-use).

        Raises the registry's ``already_used`` error if not currently issued and
        its ``expired`` error if the TTL elapsed.
        """
        now = self._clock()
        with self._lock:
            entry = self._entries.get(capability.capability_id)
            if entry is None or entry.capability is not capability:
                raise self._errors.mismatch(detail="unknown capability")
            if capability.is_expired(now):
                raise self._errors.expired()
            if entry.state != _STATE_ISSUED:
                raise self._errors.already_used()
            entry.state = _STATE_CLAIMED

    def consume(self, capability: ExecutionCapability) -> None:
        """Mark a claimed capability consumed (irreversible)."""
        with self._lock:
            entry = self._entries.get(capability.capability_id)
            if entry is not None:
                entry.state = _STATE_CONSUMED

    def release(self, capability: ExecutionCapability) -> None:
        """Return a claimed capability to issued — only when no change occurred."""
        with self._lock:
            entry = self._entries.get(capability.capability_id)
            if entry is not None and entry.state == _STATE_CLAIMED:
                entry.state = _STATE_ISSUED

    def state_of(self, capability: ExecutionCapability) -> str | None:
        """Return the current lifecycle state (testing/introspection)."""
        with self._lock:
            entry = self._entries.get(capability.capability_id)
            return entry.state if entry else None
