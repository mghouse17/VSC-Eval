"""Execution capability and single-use, process-local capability registry (D9).

Every execution — ALLOW/WARN or approved ESCALATE — requires a
``FilesystemExecutionCapability`` (R30, uniform model), so the executor's
validation path is identical for all decisions. The capability is unforgeable by
construction (a module-private token, mirroring ``VerifiedGitHubEvent``): only
``CapabilityRegistry`` can mint one.

The registry enforces an atomic ``issued → claimed → consumed`` lifecycle under a
lock (R24): a capability can be claimed exactly once. Persistence across process
restarts is out of scope (documented) — capabilities are process-local objects.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Callable
from uuid import uuid4

from voscus.guarded_files.errors import (
    AuthorizationAlreadyUsedError,
    AuthorizationExpiredError,
    AuthorizationMismatchError,
)
from voscus.guarded_files.models import ActorIdentity

__all__ = ["FilesystemExecutionCapability", "CapabilityRegistry"]

# Module-private minting token. Held only by CapabilityRegistry; external code
# cannot construct a capability because it cannot supply this object.
_CONSTRUCTION_TOKEN = object()

_ENGINE_ISSUER = "engine"

_STATE_ISSUED = "issued"
_STATE_CLAIMED = "claimed"
_STATE_CONSUMED = "consumed"


class FilesystemExecutionCapability:
    """An unforgeable, single-use authorization to execute one exact operation.

    Binds both fingerprints plus the decision/policy identity. Instances are
    immutable and can only be minted by ``CapabilityRegistry``.
    """

    # Slots are populated via object.__setattr__ (immutability), which pylint's
    # static analysis does not associate with the declared __slots__.
    # pylint: disable=no-member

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
            raise AuthorizationMismatchError(
                detail="FilesystemExecutionCapability cannot be constructed directly"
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
        raise AttributeError("FilesystemExecutionCapability is immutable")

    def __delattr__(self, *_args: object) -> None:  # pragma: no cover - immutability
        raise AttributeError("FilesystemExecutionCapability is immutable")

    # --- read-only accessors ---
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
    capability: FilesystemExecutionCapability
    state: str = field(default=_STATE_ISSUED)


class CapabilityRegistry:
    """Locked, process-local registry that mints and single-uses capabilities."""

    def __init__(self, clock: Callable[[], datetime] | None = None) -> None:
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = threading.Lock()
        self._entries: dict[str, _RegistryEntry] = {}

    def _issue(  # pylint: disable=too-many-arguments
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
    ) -> FilesystemExecutionCapability:
        now = self._clock()
        capability = FilesystemExecutionCapability(
            _CONSTRUCTION_TOKEN,
            capability_id=f"fscap_{uuid4()}",
            operation_id=f"fsop_{uuid4()}",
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

    def issue_engine(
        self, **kwargs: object
    ) -> FilesystemExecutionCapability:
        """Mint an engine-issued capability for an ALLOW/WARN decision."""
        return self._issue(issuer=_ENGINE_ISSUER, approver=None, **kwargs)  # type: ignore[arg-type]

    def issue_approver(
        self, *, approver: ActorIdentity, **kwargs: object
    ) -> FilesystemExecutionCapability:
        """Mint an approver-issued capability for an approved ESCALATE decision."""
        return self._issue(  # type: ignore[arg-type]
            issuer=f"{approver.actor_type}:{approver.actor_id}",
            approver=approver,
            **kwargs,
        )

    def claim(self, capability: FilesystemExecutionCapability) -> None:
        """Atomically move a capability from issued → claimed (single-use, R24).

        Raises ``AuthorizationAlreadyUsedError`` if not currently issued and
        ``AuthorizationExpiredError`` if the TTL elapsed.
        """
        now = self._clock()
        with self._lock:
            entry = self._entries.get(capability.capability_id)
            if entry is None or entry.capability is not capability:
                raise AuthorizationMismatchError(detail="unknown capability")
            if capability.is_expired(now):
                raise AuthorizationExpiredError()
            if entry.state != _STATE_ISSUED:
                raise AuthorizationAlreadyUsedError()
            entry.state = _STATE_CLAIMED

    def consume(self, capability: FilesystemExecutionCapability) -> None:
        """Mark a claimed capability consumed (irreversible)."""
        with self._lock:
            entry = self._entries.get(capability.capability_id)
            if entry is not None:
                entry.state = _STATE_CONSUMED

    def release(self, capability: FilesystemExecutionCapability) -> None:
        """Return a claimed capability to issued — only when no change occurred."""
        with self._lock:
            entry = self._entries.get(capability.capability_id)
            if entry is not None and entry.state == _STATE_CLAIMED:
                entry.state = _STATE_ISSUED

    def state_of(self, capability: FilesystemExecutionCapability) -> str | None:
        """Return the current lifecycle state (testing/introspection)."""
        with self._lock:
            entry = self._entries.get(capability.capability_id)
            return entry.state if entry else None
