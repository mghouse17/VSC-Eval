"""Execution capability registry: single-use, expiry, forgery resistance."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from voscus.guarded_files.authorization import (
    CapabilityRegistry,
    FilesystemExecutionCapability,
)
from voscus.guarded_files.errors import (
    AuthorizationAlreadyUsedError,
    AuthorizationExpiredError,
    AuthorizationMismatchError,
)
from voscus.guarded_files.models import ActorIdentity


class _Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 7, 25, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now


def _issue(registry: CapabilityRegistry, **overrides):
    params = {
        "request_fingerprint": "reqfp",
        "assessment_fingerprint": "assessfp",
        "action_id": "act-1",
        "decision_id": "dec-1",
        "decision": "WARN",
        "policy_version": "v1",
        "policy_digest": "digest",
        "approval_reference": None,
        "ttl_seconds": 300,
        "warnings": (),
    }
    params.update(overrides)
    return registry.issue_engine(**params)


def test_direct_construction_forbidden():
    with pytest.raises(AuthorizationMismatchError):
        FilesystemExecutionCapability(
            object(),
            capability_id="x", operation_id="y",
            request_fingerprint="r", assessment_fingerprint="a",
            action_id="act", decision_id="dec", decision="WARN",
            policy_version="v", policy_digest="d", issuer="engine",
            approver=None, approval_reference=None,
            issued_at=datetime.now(UTC), expires_at=datetime.now(UTC),
            warnings=(),
        )


def test_capability_is_immutable():
    reg = CapabilityRegistry(clock=_Clock())
    cap = _issue(reg)
    with pytest.raises(AttributeError):
        cap._request_fingerprint = "tampered"  # type: ignore[attr-defined]  # pylint: disable=protected-access


def test_issue_claim_consume():
    reg = CapabilityRegistry(clock=_Clock())
    cap = _issue(reg)
    assert reg.state_of(cap) == "issued"
    reg.claim(cap)
    assert reg.state_of(cap) == "claimed"
    reg.consume(cap)
    assert reg.state_of(cap) == "consumed"


def test_double_claim_rejected():
    reg = CapabilityRegistry(clock=_Clock())
    cap = _issue(reg)
    reg.claim(cap)
    with pytest.raises(AuthorizationAlreadyUsedError):
        reg.claim(cap)


def test_expired_capability_rejected():
    clock = _Clock()
    reg = CapabilityRegistry(clock=clock)
    cap = _issue(reg, ttl_seconds=60)
    clock.now = clock.now + timedelta(seconds=61)
    with pytest.raises(AuthorizationExpiredError):
        reg.claim(cap)


def test_release_returns_to_issued():
    reg = CapabilityRegistry(clock=_Clock())
    cap = _issue(reg)
    reg.claim(cap)
    reg.release(cap)
    assert reg.state_of(cap) == "issued"
    reg.claim(cap)  # claimable again after release


def test_approver_issued_capability_records_approver():
    reg = CapabilityRegistry(clock=_Clock())
    approver = ActorIdentity(actor_type="human", actor_id="ap-1")
    cap = reg.issue_approver(
        approver=approver,
        request_fingerprint="r", assessment_fingerprint="a",
        action_id="act", decision_id="dec", decision="ESCALATE",
        policy_version="v", policy_digest="d",
        approval_reference="ticket-9", ttl_seconds=120, warnings=(),
    )
    assert cap.issuer == "human:ap-1"
    assert cap.approver == approver
    assert cap.approval_reference == "ticket-9"
    assert cap.single_use is True
