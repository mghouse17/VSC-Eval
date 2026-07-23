"""wait_for_approval: Option-B contract, bounded monotonic polling, no real sleep."""

from __future__ import annotations

import httpx
import pytest

from tests.sdk.support import (
    FakeClock,
    approval_body,
    error_body,
    make_approvals,
    queue_handler,
)
from voscus_sdk.exceptions import (
    VoscusApprovalCancelledError,
    VoscusApprovalExpiredError,
    VoscusApprovalRejectedError,
    VoscusApprovalWaitTimeoutError,
    VoscusConfigError,
    VoscusNotFoundError,
)
from voscus_sdk.models.approvals import Approval, ApprovalStatus


def _resp(body: dict) -> httpx.Response:
    return httpx.Response(200, json=body)


# ---------------------------------------------------------------------------
# Happy path & first-read-before-sleep
# ---------------------------------------------------------------------------


def test_already_approved_returns_immediately_without_sleeping():
    clock = FakeClock()
    handler = queue_handler([_resp(approval_body(status="approved"))])
    approvals = make_approvals(handler, clock=clock.time, sleep=clock.sleep)
    result = approvals.wait("ap_1", timeout=10.0, poll_interval=2.0)
    assert isinstance(result, Approval)
    assert result.status is ApprovalStatus.APPROVED
    assert not clock.sleeps  # first GET happened before any sleep


def test_pending_then_approved_polls_once():
    clock = FakeClock()
    record: list[httpx.Request] = []
    handler = queue_handler(
        [_resp(approval_body(status="pending")), _resp(approval_body(status="approved"))],
        record=record,
    )
    approvals = make_approvals(handler, clock=clock.time, sleep=clock.sleep)
    result = approvals.wait("ap_1", timeout=10.0, poll_interval=2.0)
    assert result.status is ApprovalStatus.APPROVED
    assert clock.sleeps == [2.0]  # one poll interval
    assert len(record) == 2


# ---------------------------------------------------------------------------
# Terminal non-approved outcomes raise typed exceptions (Option B)
# ---------------------------------------------------------------------------


def test_rejected_raises_typed_exception_with_payload():
    clock = FakeClock()
    handler = queue_handler(
        [_resp(approval_body(status="pending")), _resp(approval_body(status="rejected"))]
    )
    approvals = make_approvals(handler, clock=clock.time, sleep=clock.sleep)
    with pytest.raises(VoscusApprovalRejectedError) as excinfo:
        approvals.wait("ap_1", timeout=10.0, poll_interval=2.0)
    assert excinfo.value.approval_id == "ap_1"
    assert excinfo.value.approval.status is ApprovalStatus.REJECTED


def test_cancelled_raises_typed_exception():
    clock = FakeClock()
    handler = queue_handler([_resp(approval_body(status="cancelled"))])
    approvals = make_approvals(handler, clock=clock.time, sleep=clock.sleep)
    with pytest.raises(VoscusApprovalCancelledError):
        approvals.wait("ap_1", timeout=10.0, poll_interval=2.0)


def test_server_expired_raises_expired_not_timeout():
    clock = FakeClock()
    handler = queue_handler([_resp(approval_body(status="expired"))])
    approvals = make_approvals(handler, clock=clock.time, sleep=clock.sleep)
    with pytest.raises(VoscusApprovalExpiredError):
        approvals.wait("ap_1", timeout=10.0, poll_interval=2.0)


# ---------------------------------------------------------------------------
# Client timeout is distinct from server expiry; bounded; never sleeps past deadline
# ---------------------------------------------------------------------------


def test_client_timeout_raises_wait_timeout_distinct_from_expiry():
    clock = FakeClock()
    # Always pending. timeout=1, poll_interval=5 -> the single sleep is clamped to
    # the remaining deadline (1s), not the poll interval; then a fetch at the
    # deadline finds remaining<=0 and raises the client timeout.
    handler = queue_handler([_resp(approval_body(status="pending"))])
    approvals = make_approvals(handler, clock=clock.time, sleep=clock.sleep)
    with pytest.raises(VoscusApprovalWaitTimeoutError) as excinfo:
        approvals.wait("ap_1", timeout=1.0, poll_interval=5.0)
    assert excinfo.value.approval_id == "ap_1"
    assert excinfo.value.last_status is ApprovalStatus.PENDING
    # Never slept beyond the remaining deadline: min(5, 1) == 1.
    assert clock.sleeps == [1.0]


def test_no_fetch_after_deadline_is_known_elapsed():
    clock = FakeClock()
    record: list[httpx.Request] = []
    handler = queue_handler([_resp(approval_body(status="pending"))], record=record)
    approvals = make_approvals(handler, clock=clock.time, sleep=clock.sleep)
    with pytest.raises(VoscusApprovalWaitTimeoutError):
        approvals.wait("ap_1", timeout=1.0, poll_interval=5.0)
    # fetch@t0 (pending) -> sleep 1 -> fetch@deadline (pending, remaining==0) -> raise.
    # Exactly two fetches; no fetch after the timeout is detected.
    assert len(record) == 2


# ---------------------------------------------------------------------------
# Validation of timeout / poll_interval (positive & finite; no infinite wait)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [None, 0, -1.0, float("inf"), float("nan"), True])
def test_invalid_timeout_raises_config_error(bad):
    approvals = make_approvals(queue_handler([_resp(approval_body(status="approved"))]))
    with pytest.raises(VoscusConfigError):
        approvals.wait("ap_1", timeout=bad, poll_interval=2.0)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", [None, 0, -1.0, float("inf"), float("nan")])
def test_invalid_poll_interval_raises_config_error(bad):
    approvals = make_approvals(queue_handler([_resp(approval_body(status="approved"))]))
    with pytest.raises(VoscusConfigError):
        approvals.wait("ap_1", timeout=10.0, poll_interval=bad)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Transport errors: non-retryable propagates; polling is not transport retry
# ---------------------------------------------------------------------------


def test_non_retryable_transport_error_propagates():
    clock = FakeClock()
    handler = queue_handler([httpx.Response(404, json=error_body("not_found", "no route"))])
    approvals = make_approvals(handler, clock=clock.time, sleep=clock.sleep)
    with pytest.raises(VoscusNotFoundError):
        approvals.wait("ap_1", timeout=10.0, poll_interval=2.0)


def test_transient_retryable_error_is_retried_by_transport_then_resolves():
    clock = FakeClock()
    # 503 (transport-retryable) then an approved body — the transport retries the GET
    # (no real sleep — injected), and the poll loop sees APPROVED on the first
    # successful read (no poll sleep recorded).
    handler = queue_handler(
        [
            httpx.Response(503, json=error_body("policy_not_loaded", "warming up")),
            _resp(approval_body(status="approved")),
        ]
    )
    approvals = make_approvals(handler, clock=clock.time, sleep=clock.sleep)
    result = approvals.wait("ap_1", timeout=10.0, poll_interval=2.0)
    assert result.status is ApprovalStatus.APPROVED
    assert not clock.sleeps  # polling never sleeps; the retry was transport-level
