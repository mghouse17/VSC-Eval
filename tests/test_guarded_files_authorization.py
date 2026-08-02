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


class _StubConsumedApproval:
    """Structural stand-in for ConsumedApproval (registry unit tests only).

    ``CapabilityRegistry`` is governance-neutral: it accepts anything matching
    ``ConsumedApprovalProtocol`` and never imports the approvals package. So
    this stub exercises the registry's own contract and proves nothing about
    the authority boundary — that is enforced one layer up, where the only
    obtainable ConsumedApproval comes from a committed consumption. See
    ``tests/test_approval_authorization.py``.
    """

    def __init__(self, *, approval_id: str, reviewer: str, capability_id: str) -> None:
        self.approval_id = approval_id
        self.reviewer = reviewer
        self.capability_id = capability_id


def _consumed_approval(*, approval_id: str, reviewer: str, capability_id: str):
    return _StubConsumedApproval(
        approval_id=approval_id, reviewer=reviewer, capability_id=capability_id
    )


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


def test_issue_approver_rejects_a_raw_actor_identity():
    """The minting chain no longer accepts an identity a caller chose.

    This is the shape of the audit Gate 1 bypass: an ``ActorIdentity`` was all
    it took to mint an approver capability. The keyword is gone, so the call
    does not merely fail a check — it does not typecheck.
    """
    reg = CapabilityRegistry(clock=_Clock())
    with pytest.raises(TypeError):
        reg.issue_approver(  # type: ignore[call-arg]
            approver=ActorIdentity(actor_type="human", actor_id="ap-1"),
            request_fingerprint="r", assessment_fingerprint="a",
            action_id="act", decision_id="dec", decision="ESCALATE",
            policy_version="v", policy_digest="d",
            approval_reference="ticket-9", ttl_seconds=120, warnings=(),
        )


def test_approver_issued_capability_derives_everything_from_the_consumption():
    """Issuer, approver and approval_reference come from the consumed approval.

    None of the three is a caller input any more, and the capability id is the
    one stamped onto the escalation row during consumption — so the row, the
    execution metadata and the capability object all name the same thing.
    """
    reg = CapabilityRegistry(clock=_Clock())
    consumed = _consumed_approval(
        approval_id="esc-7", reviewer="ap-1", capability_id="cap-fixed"
    )
    cap = reg.issue_approver(
        consumed_approval=consumed,
        request_fingerprint="r", assessment_fingerprint="a",
        action_id="act", decision_id="dec", decision="ESCALATE",
        policy_version="v", policy_digest="d", ttl_seconds=120, warnings=(),
    )
    assert cap.capability_id == "cap-fixed"
    assert cap.issuer == "approval:esc-7"
    assert cap.approver == ActorIdentity(actor_type="human", actor_id="ap-1")
    assert cap.approval_reference == "esc-7"
    assert cap.single_use is True
