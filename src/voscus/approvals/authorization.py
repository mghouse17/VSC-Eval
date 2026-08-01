"""Approval authorization: the only route from a persisted approval to a capability.

Audit Gate 1 items 1-3. Before this module, ``GuardedFilesystem.authorize`` and its
shell/Git siblings took an ``ActorIdentity`` the caller supplied and minted an
approver capability from it. Nothing consulted a persisted approval, so an agent
could nominate itself as approver and execute its own ``ESCALATE``.

Authorization now derives from one place: an ``escalations`` row that is
approved, authenticated, bound to this decision, unexpired, unconditioned,
policy-current and unspent. Verification and consumption happen in the caller's
transaction so consumption commits atomically with the execution claim.

The `ConsumedApproval` token
---------------------------
Deleting the public ``authorize()`` methods is necessary but not sufficient: a
raw ``ActorIdentity`` could still reach ``CapabilityRegistry.issue_approver``
through the runtime connectors. So the minting chain no longer accepts an
identity at all — it accepts a :class:`ConsumedApproval`, which only
:func:`consume_approval_for_execution` can construct, using the same
module-private construction-token pattern ``ExecutionCapability`` uses.

The result is that an approver capability cannot exist without a committed
consumption of a persisted approval. That is enforced by construction, not by a
convention a future caller could overlook.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

__all__ = [
    "ApprovalAuthorizationError",
    "ApprovalNotAuthorizableError",
    "ApprovalAlreadyConsumedError",
    "ApprovalSupersededError",
    "ApprovalExpiredForAuthorizationError",
    "ApprovalBindingMismatchError",
    "ApprovalProvenanceError",
    "ApprovalConditionsUnsupportedError",
    "ApprovalPolicyMismatchError",
    "ConsumedApproval",
    "AUTHENTICATED_IDENTITY_SOURCE",
    "consume_approval_for_execution",
    "supersede_approval",
]

# Only this provenance may authorize an execution. A reviewer string the caller
# chose is not provenance, so the self-asserted sources are recorded for audit
# and refused here.
AUTHENTICATED_IDENTITY_SOURCE: Final[str] = "api_authenticated"

_TS_FORMAT = "%Y-%m-%d %H:%M:%S"

# Held only by this module. External code cannot construct a ConsumedApproval
# because it cannot supply this object.
_CONSTRUCTION_TOKEN = object()


class ApprovalAuthorizationError(RuntimeError):
    """Base class: this approval may not authorize this execution."""

    code = "approval_not_authorizable"


class ApprovalNotAuthorizableError(ApprovalAuthorizationError):
    """The approval does not exist, or is not in an approved terminal state."""

    code = "approval_not_approved"


class ApprovalAlreadyConsumedError(ApprovalAuthorizationError):
    """The approval was already spent on an execution."""

    code = "approval_already_consumed"


class ApprovalSupersededError(ApprovalAuthorizationError):
    """The approval was invalidated before it could be spent."""

    code = "approval_superseded"


class ApprovalExpiredForAuthorizationError(ApprovalAuthorizationError):
    """The approval's TTL elapsed before it was spent."""

    code = "approval_expired"


class ApprovalBindingMismatchError(ApprovalAuthorizationError):
    """The approval belongs to a different decision or action."""

    code = "approval_binding_mismatch"


class ApprovalProvenanceError(ApprovalAuthorizationError):
    """The reviewer was self-asserted rather than authenticated."""

    code = "approval_provenance_unverified"


class ApprovalConditionsUnsupportedError(ApprovalAuthorizationError):
    """The approval carries conditions Voscus cannot evaluate."""

    code = "approval_conditions_unsupported"


class ApprovalPolicyMismatchError(ApprovalAuthorizationError):
    """The approval was granted under a different policy version."""

    code = "approval_stale_policy"


@dataclass(frozen=True)
# Eight attributes, all load-bearing: they are the evidence a reviewer needs to
# reconstruct who authorized what, and collapsing them into a nested object
# would only move the same fields one level down.
# pylint: disable=too-many-instance-attributes
class ConsumedApproval:
    """Proof that a persisted approval was verified and spent exactly once.

    Constructible only by :func:`consume_approval_for_execution`. Passing one of
    these is how a caller demonstrates authorization; there is no other way to
    obtain one, and the capability-minting chain accepts nothing else.
    """

    approval_id: str
    decision_id: str
    action_id: str
    reviewer: str
    identity_source: str
    capability_id: str
    execution_id: str
    consumed_at: str

    def __init__(  # pylint: disable=too-many-arguments
        self,
        token: object,
        *,
        approval_id: str,
        decision_id: str,
        action_id: str,
        reviewer: str,
        identity_source: str,
        capability_id: str,
        execution_id: str,
        consumed_at: str,
    ) -> None:
        if token is not _CONSTRUCTION_TOKEN:
            raise ApprovalAuthorizationError(
                "ConsumedApproval cannot be constructed directly; it is issued "
                "only by consume_approval_for_execution()"
            )
        object.__setattr__(self, "approval_id", approval_id)
        object.__setattr__(self, "decision_id", decision_id)
        object.__setattr__(self, "action_id", action_id)
        object.__setattr__(self, "reviewer", reviewer)
        object.__setattr__(self, "identity_source", identity_source)
        object.__setattr__(self, "capability_id", capability_id)
        object.__setattr__(self, "execution_id", execution_id)
        object.__setattr__(self, "consumed_at", consumed_at)

    def audit_summary(self) -> dict[str, Any]:
        """Audit-safe summary. Identifiers and provenance only."""
        return {
            "approval_id": self.approval_id,
            "decision_id": self.decision_id,
            "action_id": self.action_id,
            "reviewer": self.reviewer,
            "identity_source": self.identity_source,
            "capability_id": self.capability_id,
            "execution_id": self.execution_id,
            "consumed_at": self.consumed_at,
        }


def _format_ts(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime(_TS_FORMAT)


def _load_row(conn: sqlite3.Connection, approval_id: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT e.*, d.action_id AS decision_action_id "
        "FROM escalations e "
        "LEFT JOIN decisions d ON d.decision_id = e.decision_id "
        "WHERE e.escalation_id = ?",
        (approval_id,),
    ).fetchone()


def _verify(  # pylint: disable=too-many-branches
    row: sqlite3.Row,
    *,
    decision_id: str,
    action_id: str,
    active_policy_version: str | None,
    now: datetime,
) -> None:
    """Raise the specific reason this approval may not authorize. Order matters:
    the most specific, most actionable reason is reported first."""
    if row["authorization_superseded_at"] is not None:
        raise ApprovalSupersededError(
            f"approval was superseded: {row['authorization_superseded_reason']}"
        )
    if row["authorization_consumed_at"] is not None:
        raise ApprovalAlreadyConsumedError(
            "approval was already consumed by execution "
            f"{row['authorization_execution_id']!r}"
        )
    if row["status"] != "approved" or row["review_outcome"] != "approved":
        raise ApprovalNotAuthorizableError(
            f"approval status is {row['status']!r}, not approved"
        )

    # Decision binding, then action binding through the decision. An approval
    # granted for one decision must not authorize another.
    if row["decision_id"] != decision_id:
        raise ApprovalBindingMismatchError(
            "approval belongs to a different decision"
        )
    if row["decision_action_id"] is not None and row["decision_action_id"] != action_id:
        raise ApprovalBindingMismatchError(
            "approval's decision belongs to a different action"
        )

    # Provenance. A reviewer the caller could choose is not provenance, so only
    # api_authenticated qualifies; cli_self_asserted and api_self_asserted do not.
    if row["identity_source"] != AUTHENTICATED_IDENTITY_SOURCE:
        raise ApprovalProvenanceError(
            f"reviewer provenance is {row['identity_source']!r}; only "
            f"{AUTHENTICATED_IDENTITY_SOURCE!r} may authorize an execution"
        )
    if not row["reviewer"] or not str(row["reviewer"]).strip():
        raise ApprovalProvenanceError("approval records no reviewer")

    # Conditions. Voscus has no evaluator, so anything non-empty fails closed
    # rather than being silently ignored.
    raw_conditions = row["conditions_json"]
    if raw_conditions:
        try:
            conditions = json.loads(raw_conditions)
        except json.JSONDecodeError as exc:
            raise ApprovalConditionsUnsupportedError(
                "approval carries unparseable conditions"
            ) from exc
        if conditions:
            raise ApprovalConditionsUnsupportedError(
                "approval carries conditions Voscus cannot evaluate"
            )

    # Policy binding. An approval granted under one policy must not be spent
    # under another. (Full policy-DIGEST binding is audit Gate 2 item 5; this
    # binds the version, which is what is recorded at escalation creation.)
    if active_policy_version is not None:
        recorded = row["policy_version"]
        if recorded is None:
            raise ApprovalPolicyMismatchError(
                "approval records no policy version and cannot be bound"
            )
        if recorded != active_policy_version:
            raise ApprovalPolicyMismatchError(
                f"approval was granted under policy {recorded!r}, active policy "
                f"is {active_policy_version!r}"
            )

    # Expiry, on the server clock.
    expires_at = row["expires_at"]
    if expires_at is not None and str(expires_at) <= _format_ts(now):
        raise ApprovalExpiredForAuthorizationError("approval expired before use")


def consume_approval_for_execution(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection,
    *,
    approval_id: str,
    decision_id: str,
    action_id: str,
    capability_id: str,
    execution_id: str,
    active_policy_version: str | None = None,
    now: datetime | None = None,
) -> ConsumedApproval:
    """Verify and spend an approval. Returns the token that permits minting.

    **Caller owns the transaction and this function never commits.** That is the
    point: the caller wraps this together with the execution claim, so the
    approval and the execution commit or roll back as one. An approval can then
    never be spent without an execution, nor re-spent after one.

    ``execution_id`` must already exist — ``authorization_execution_id`` has a
    foreign key to ``executions`` — which is why the caller's ordering is create
    execution, authorize execution, then consume.
    """
    moment = now or datetime.now(UTC)
    row = _load_row(conn, approval_id)
    if row is None:
        raise ApprovalNotAuthorizableError(f"no approval {approval_id!r}")

    _verify(
        row, decision_id=decision_id, action_id=action_id,
        active_policy_version=active_policy_version, now=moment,
    )

    consumed_at = _format_ts(moment)
    # The CAS re-checks every mutable precondition. _verify() gives a good error
    # message; this is what actually makes consumption single-use under
    # concurrency, and it is the only thing that decides.
    cursor = conn.execute(
        """
        UPDATE escalations
           SET authorization_consumed_at = ?,
               authorization_capability_id = ?,
               authorization_execution_id = ?
         WHERE escalation_id = ?
           AND decision_id = ?
           AND status = 'approved'
           AND review_outcome = 'approved'
           AND identity_source = ?
           AND authorization_consumed_at IS NULL
           AND authorization_superseded_at IS NULL
           AND (expires_at IS NULL OR expires_at > ?)
        """,
        (
            consumed_at, capability_id, execution_id,
            approval_id, decision_id, AUTHENTICATED_IDENTITY_SOURCE, consumed_at,
        ),
    )
    if cursor.rowcount == 0:
        # Lost the race, or something changed between verification and the CAS.
        # Re-read so the caller gets the true current reason rather than a
        # generic failure.
        current = _load_row(conn, approval_id)
        if current is not None:
            _verify(
                current, decision_id=decision_id, action_id=action_id,
                active_policy_version=active_policy_version, now=moment,
            )
        raise ApprovalAlreadyConsumedError(
            "approval could not be consumed; another execution won the race"
        )

    return ConsumedApproval(
        _CONSTRUCTION_TOKEN,
        approval_id=approval_id,
        decision_id=decision_id,
        action_id=action_id,
        reviewer=str(row["reviewer"]),
        identity_source=str(row["identity_source"]),
        capability_id=capability_id,
        execution_id=execution_id,
        consumed_at=consumed_at,
    )


def supersede_approval(
    conn: sqlite3.Connection,
    *,
    approval_id: str,
    reason: str,
    now: datetime | None = None,
) -> bool:
    """Invalidate an unspent approval. Returns True if it was superseded.

    Caller owns the transaction. An already-consumed approval is left alone: it
    was legitimately spent, and rewriting that history would be a lie.
    """
    moment = now or datetime.now(UTC)
    cursor = conn.execute(
        """
        UPDATE escalations
           SET authorization_superseded_at = ?, authorization_superseded_reason = ?
         WHERE escalation_id = ?
           AND authorization_consumed_at IS NULL
           AND authorization_superseded_at IS NULL
        """,
        (_format_ts(moment), reason, approval_id),
    )
    return cursor.rowcount == 1
