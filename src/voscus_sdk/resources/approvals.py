"""Approvals resource — list, get, wait, approve, reject, cancel.

Targets the operator Approval Lifecycle API (``/approvals``) served by
``voscus.routes.approvals``. Approve/reject/cancel resolve a pending approval through
the server's audited compare-and-swap; ``wait`` polls ``GET /approvals/{id}`` under the
bounded Option-B contract. Request shapes and response parsing are exercised by
mocked-response unit tests.
"""

from __future__ import annotations

import math
import time
from typing import Any, Callable, Mapping
from urllib.parse import urlencode

from voscus_sdk.config import ClientConfig
from voscus_sdk.exceptions import (
    VoscusApprovalCancelledError,
    VoscusApprovalExpiredError,
    VoscusApprovalRejectedError,
    VoscusApprovalWaitTimeoutError,
    VoscusConfigError,
)
from voscus_sdk.identifiers import generate_idempotency_key
from voscus_sdk.models.approvals import Approval, ApprovalStatus
from voscus_sdk.resources.base import Resource
from voscus_sdk.transport.http import HttpTransport

__all__ = ["Approvals"]


def _validate_positive_finite(name: str, value: Any) -> None:
    """Raise VoscusConfigError unless ``value`` is a positive, finite real number."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise VoscusConfigError(f"{name} must be a positive, finite number")
    if not math.isfinite(value) or value <= 0:
        raise VoscusConfigError(f"{name} must be a positive, finite number")


class Approvals(Resource):
    """Client for the (future) approvals endpoints, plus bounded approval polling.

    Requires a future server route — see module docstring. The monotonic ``clock``
    and ``sleep`` used by :meth:`wait` are injected via this constructor (an
    internal test seam), keeping the public ``wait`` signature free of them.
    """

    __slots__ = ("_clock", "_sleep")

    def __init__(
        self,
        transport: HttpTransport,
        config: ClientConfig,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__(transport, config)
        self._clock = clock
        self._sleep = sleep

    def list(  # pylint: disable=too-many-arguments,too-many-locals
        self,
        *,
        project_id: str | None = None,
        status: str | None = None,
        agent: str | None = None,
        action_type: str | None = None,
        decision: str | None = None,
        repository: str | None = None,
        created_after: str | None = None,
        created_before: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> list[Approval]:
        """List approvals — ``GET /approvals`` (newest first).

        Filters mirror the server (status, agent, action_type, decision, repository,
        created_after/before) with keyset ``cursor`` pagination. Falls back to the
        client's ``default_project_id`` when ``project_id`` is not given.
        """
        params: dict[str, str] = {}
        effective_project = project_id or self._config.default_project_id
        if effective_project is not None:
            params["project_id"] = effective_project
        for key, value in (
            ("status", status), ("agent", agent), ("action_type", action_type),
            ("decision", decision), ("repository", repository),
            ("created_after", created_after), ("created_before", created_before),
            ("cursor", cursor),
        ):
            if value is not None:
                params[key] = value
        if limit is not None:
            params["limit"] = str(limit)
        path = "/approvals" + _query(params)
        response = self._transport.request("GET", path)
        meta = self._meta(response)
        body = response.body
        items = body.get("approvals") if isinstance(body, Mapping) else body
        if not isinstance(items, (list, tuple)):
            items = []
        return [Approval.from_response(item, meta=meta) for item in items]

    def get(self, approval_id: str) -> Approval:
        """Fetch one approval — ``GET /approvals/{id}`` (future server route)."""
        response = self._transport.request("GET", f"/approvals/{approval_id}")
        return Approval.from_response(response.body, meta=self._meta(response))

    def wait(
        self,
        approval_id: str,
        *,
        timeout: float = 300.0,
        poll_interval: float = 2.0,
    ) -> Approval:
        """Poll ``GET /approvals/{id}`` until a terminal status or the deadline.

        Option-B contract: **returns the `Approval` only when APPROVED**; a terminal
        REJECTED/EXPIRED/CANCELLED raises the corresponding typed exception; and the
        client-side deadline raises :class:`VoscusApprovalWaitTimeoutError` — which is
        **distinct** from the server-side ``EXPIRED`` status. ``timeout`` and
        ``poll_interval`` must be positive and finite (no unbounded waiting).

        Bounded, monotonic loop; performs no sleep before the first request, no
        request once the deadline is known elapsed, and never sleeps past the
        remaining deadline. (Pending server route — 404 today.)
        """
        _validate_positive_finite("timeout", timeout)
        _validate_positive_finite("poll_interval", poll_interval)
        started_at = self._clock()
        deadline = started_at + timeout
        last_status: ApprovalStatus | None = None
        while True:
            approval = self.get(approval_id)  # first read happens before any sleep
            status = approval.status
            if status is ApprovalStatus.APPROVED:
                return approval
            if status is ApprovalStatus.REJECTED:
                raise VoscusApprovalRejectedError(
                    "approval was rejected", approval=approval, approval_id=approval_id
                )
            if status is ApprovalStatus.EXPIRED:
                raise VoscusApprovalExpiredError(
                    "approval expired (server-side)", approval=approval,
                    approval_id=approval_id,
                )
            if status is ApprovalStatus.CANCELLED:
                raise VoscusApprovalCancelledError(
                    "approval was cancelled", approval=approval, approval_id=approval_id
                )
            # Non-terminal (PENDING): decide whether to keep waiting.
            last_status = status
            remaining = deadline - self._clock()
            if remaining <= 0:
                raise VoscusApprovalWaitTimeoutError(
                    f"approval {approval_id} not resolved within {timeout}s",
                    approval_id=approval_id,
                    elapsed=self._clock() - started_at,
                    last_status=last_status,
                )
            self._sleep(min(poll_interval, remaining))

    def approve(  # pylint: disable=too-many-arguments
        self,
        approval_id: str,
        *,
        reviewer: str,
        reason: str | None = None,
        conditions: Mapping[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> Approval:
        """Approve — ``POST /approvals/{id}/approve`` (future server route)."""
        return self._decide(
            approval_id, "approve",
            reviewer=reviewer, reason=reason, conditions=conditions,
            idempotency_key=idempotency_key,
        )

    def reject(
        self,
        approval_id: str,
        *,
        reviewer: str,
        reason: str | None = None,
        idempotency_key: str | None = None,
    ) -> Approval:
        """Reject — ``POST /approvals/{id}/reject``."""
        return self._decide(
            approval_id, "reject",
            reviewer=reviewer, reason=reason, conditions=None,
            idempotency_key=idempotency_key,
        )

    def cancel(
        self,
        approval_id: str,
        *,
        reviewer: str,
        reason: str | None = None,
        idempotency_key: str | None = None,
    ) -> Approval:
        """Cancel — ``POST /approvals/{id}/cancel``.

        Operator-initiated cancellation of the review (distinct from reject, timeout,
        and expiry). A cancelled approval is terminal and never executes.
        """
        return self._decide(
            approval_id, "cancel",
            reviewer=reviewer, reason=reason, conditions=None,
            idempotency_key=idempotency_key,
        )

    def _decide(  # pylint: disable=too-many-arguments
        self,
        approval_id: str,
        action: str,
        *,
        reviewer: str,
        reason: str | None,
        conditions: Mapping[str, Any] | None,
        idempotency_key: str | None,
    ) -> Approval:
        payload: dict[str, Any] = {"reviewer": reviewer}
        if reason is not None:
            payload["reason"] = reason
        if conditions is not None:
            payload["conditions"] = dict(conditions)
        response = self._transport.request(
            "POST",
            f"/approvals/{approval_id}/{action}",
            json=payload,
            idempotency_key=idempotency_key or generate_idempotency_key(),
        )
        return Approval.from_response(response.body, meta=self._meta(response))


def _query(params: Mapping[str, str]) -> str:
    if not params:
        return ""
    return "?" + urlencode(params)
