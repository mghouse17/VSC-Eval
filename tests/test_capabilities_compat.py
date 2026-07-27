"""Freezes the guarded-files capability/exception contract across the shared
capability extraction (D0/S9).

Asserts import paths, class identity, isinstance relationships, error codes,
public messages, constructor signatures, capability immutability, and registry
lifecycle remain exactly as before extraction.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from voscus.capabilities import (
    CapabilityAlreadyUsedError,
    CapabilityError,
    CapabilityExpiredError,
    CapabilityMismatchError,
    CapabilityRegistry as SharedRegistry,
    ExecutionCapability,
)
from voscus.guarded_files.authorization import (
    CapabilityRegistry,
    FilesystemExecutionCapability,
)
from voscus.guarded_files.errors import (
    AuthorizationAlreadyUsedError,
    AuthorizationExpiredError,
    AuthorizationMismatchError,
    GuardedFilesystemError,
)
from voscus.guarded_files.models import ActorIdentity as ModelsActorIdentity
from voscus.guarded_files import ActorIdentity as PkgActorIdentity


def test_auth_errors_preserve_dual_identity_and_codes():
    # Each guarded-files auth error is BOTH a shared capability error and a
    # GuardedFilesystemError, with its original code and default message.
    for cls, shared, code in [
        (AuthorizationMismatchError, CapabilityMismatchError, "authorization_mismatch"),
        (AuthorizationExpiredError, CapabilityExpiredError, "authorization_expired"),
        (AuthorizationAlreadyUsedError, CapabilityAlreadyUsedError,
         "authorization_already_used"),
    ]:
        assert issubclass(cls, shared)
        assert issubclass(cls, GuardedFilesystemError)
        assert issubclass(cls, CapabilityError)
        err = cls()
        assert err.code == code
        assert isinstance(err.public_message, str) and err.public_message
        # Constructor signature preserved.
        assert cls("msg", detail="d").public_message == "msg"


def test_actor_identity_is_shared_and_reexported():
    assert ModelsActorIdentity is PkgActorIdentity
    actor = ModelsActorIdentity(actor_type="agent", actor_id="a1")
    assert actor.to_dict() == {"actor_type": "agent", "actor_id": "a1"}


def _issue(registry):
    return registry.issue_engine(
        request_fingerprint="r", assessment_fingerprint="a", action_id="act",
        decision_id="dec", decision="WARN", policy_version="v", policy_digest="d",
        approval_reference=None, ttl_seconds=300, warnings=(),
    )


def test_guarded_files_registry_mints_filesystem_capability():
    cap = _issue(CapabilityRegistry())
    assert isinstance(cap, FilesystemExecutionCapability)
    assert isinstance(cap, ExecutionCapability)


def test_forged_construction_raises_guarded_files_error():
    with pytest.raises(AuthorizationMismatchError):
        FilesystemExecutionCapability(
            object(), capability_id="x", operation_id="y", request_fingerprint="r",
            assessment_fingerprint="a", action_id="act", decision_id="dec",
            decision="WARN", policy_version="v", policy_digest="d", issuer="engine",
            approver=None, approval_reference=None, issued_at=datetime.now(UTC),
            expires_at=datetime.now(UTC), warnings=(),
        )


def test_capability_is_immutable():
    cap = _issue(CapabilityRegistry())
    with pytest.raises(AttributeError):
        cap._request_fingerprint = "tampered"  # pylint: disable=protected-access


def test_registry_lifecycle_and_errors_are_guarded_files_typed():
    class _Clock:
        def __init__(self):
            self.now = datetime(2026, 7, 27, tzinfo=UTC)

        def __call__(self):
            return self.now

    clock = _Clock()
    reg = CapabilityRegistry(clock=clock)
    cap = _issue(reg)
    assert reg.state_of(cap) == "issued"
    reg.claim(cap)
    with pytest.raises(AuthorizationAlreadyUsedError):
        reg.claim(cap)
    reg.consume(cap)
    assert reg.state_of(cap) == "consumed"

    expiring = _issue(reg)
    clock.now = clock.now + timedelta(seconds=301)
    with pytest.raises(AuthorizationExpiredError):
        reg.claim(expiring)


def test_shared_registry_defaults_to_capability_errors():
    # A bare shared registry raises the shared (non-guarded-files) error types.
    reg = SharedRegistry()
    cap = _issue(reg)
    reg.claim(cap)
    with pytest.raises(CapabilityAlreadyUsedError):
        reg.claim(cap)
