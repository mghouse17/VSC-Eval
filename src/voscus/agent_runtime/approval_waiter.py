"""In-process approval waiter with the SDK's Option-B bounded contract (D3).

Reimplements ``voscus_sdk.resources.approvals.Approvals.wait`` semantics
server-side (no ``voscus_sdk`` import): it polls the persisted approval
(``escalations`` row, read via ``domain_store.load_approval`` — ``approval_id`` is
the ``escalation_id``) with a bounded, monotonic loop. APPROVED returns the
approval; REJECTED/EXPIRED/CANCELLED raise the matching runtime error; the
client-side deadline raises ``ExecutionTimedOutError`` (distinct from a server
EXPIRED). No busy-wait; ``timeout``/``poll_interval`` must be positive and finite.
"""

from __future__ import annotations

import math
import sqlite3
import time
from typing import Callable

from voscus.db.domain_store import load_approval
from voscus.db.store import expire_escalation_if_due
from voscus.domain_model.approval import Approval
from voscus.domain_model.enums import ApprovalStatus
from voscus.agent_runtime.errors import (
    ExecutionCancelledError,
    ExecutionExpiredError,
    ExecutionRejectedError,
    ExecutionTimedOutError,
)

__all__ = ["ApprovalWaiter"]


def _sweep_expiry(conn: sqlite3.Connection, approval_id: str) -> None:
    """Default expiry sweep: lazily expire a due approval in its own transaction.

    A no-op when TTL is disabled or the approval is not due. Wrapped in ``with conn``
    so the CAS + audit event commit atomically. Injected into ApprovalWaiter so unit
    tests that use a sentinel connection can substitute a no-op.
    """
    with conn:
        expire_escalation_if_due(conn, approval_id)


def _validate_positive_finite(name: str, value: float) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a positive, finite number")
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a positive, finite number")


class ApprovalWaiter:
    """Bounded, monotonic waiter over a persisted approval/escalation."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        expiry_sweep: Callable[[sqlite3.Connection, str], None] = _sweep_expiry,
    ) -> None:
        self._conn = conn
        self._clock = clock
        self._sleep = sleep
        self._expiry_sweep = expiry_sweep

    def wait(
        self, approval_id: str, *, timeout: float = 300.0, poll_interval: float = 2.0
    ) -> Approval:
        """Block until the approval is APPROVED, a terminal non-approval, or timeout.

        Returns the APPROVED ``Approval``; raises the matching runtime error for
        REJECTED/EXPIRED/CANCELLED, or ``ExecutionTimedOutError`` at the deadline.
        Performs the first read before any sleep and never sleeps past the
        remaining deadline.
        """
        _validate_positive_finite("timeout", timeout)
        _validate_positive_finite("poll_interval", poll_interval)
        deadline = self._clock() + timeout
        while True:
            # Lazy expiry: a due approval flips to EXPIRED here (no operator action
            # needed) so a waiting runtime never blocks on a lapsed approval.
            self._expiry_sweep(self._conn, approval_id)
            approval = load_approval(self._conn, approval_id)
            status = approval.status if approval is not None else None
            if status is ApprovalStatus.APPROVED:
                assert approval is not None
                return approval
            if status is ApprovalStatus.REJECTED:
                raise ExecutionRejectedError(approval_id=approval_id)
            if status is ApprovalStatus.EXPIRED:
                raise ExecutionExpiredError(approval_id=approval_id)
            if status is ApprovalStatus.CANCELLED:
                raise ExecutionCancelledError(approval_id=approval_id)
            # PENDING (or not yet visible): keep waiting within the deadline.
            remaining = deadline - self._clock()
            if remaining <= 0:
                raise ExecutionTimedOutError(approval_id=approval_id)
            self._sleep(min(poll_interval, remaining))
