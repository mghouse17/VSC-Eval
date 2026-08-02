"""Driving the persisted-approval flow from tests (audit Gate 1 items 1-3).

A test can no longer mint an approver capability. The facades' ``authorize()``
methods are gone, and ``ConsumedApproval`` — the only thing the capability
chain accepts — cannot be constructed outside
``voscus.approvals.authorization``. That is deliberate: a test back door would
be the same bypass the gate exists to close.

So a test that needs an ESCALATE to execute does what a real caller does:
trigger the escalation, have an operator approve the PERSISTED record through
the authenticated path, then re-invoke the SAME operation with that
``approval_id``.
"""

from __future__ import annotations

import sqlite3
from typing import Any, Callable

from voscus.db.service import DatabaseService

APPROVER_ID = "approver-1"


def approve(
    conn: sqlite3.Connection,
    approval_id: str,
    *,
    reviewed_by: str = APPROVER_ID,
    reason: str = "operator decision",
) -> None:
    """Approve a pending escalation the way the authenticated operator API does.

    ``identity_source="api_authenticated"`` is load-bearing, not boilerplate:
    authorization refuses ``cli_self_asserted`` and ``api_self_asserted``, so a
    fixture that approved any other way would produce a record no execution is
    allowed to spend.
    """
    DatabaseService(conn).resolve_approval(
        approval_id=approval_id,
        outcome="approved",
        reason=reason,
        reviewed_by=reviewed_by,
        identity_source="api_authenticated",
    )


def escalate_and_approve(
    conn: sqlite3.Connection,
    call: Callable[[], Any],
    error_type: type[Exception],
) -> str:
    """Run an operation expected to ESCALATE, approve it, return the approval_id."""
    try:
        call()
    except error_type as exc:
        approval_id = getattr(exc, "approval_id", None)
        assert approval_id, "an ESCALATE must carry a persisted approval_id"
        approve(conn, approval_id)
        return approval_id
    raise AssertionError("expected the operation to escalate")


def approved_run(
    conn: sqlite3.Connection,
    call: Callable[[str | None], Any],
    error_type: type[Exception],
) -> Any:
    """ESCALATE → operator approves → resume the SAME operation. Returns its result.

    ``call`` takes the approval_id: ``None`` on the first (escalating) attempt,
    then the real id on the resume.
    """
    approval_id = escalate_and_approve(conn, lambda: call(None), error_type)
    return call(approval_id)
