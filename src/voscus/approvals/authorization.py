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

Resuming an approved operation
------------------------------
A caller whose operation escalated re-invokes it with the ``approval_id`` it was
given. Two things must hold before that approval is spent, and neither is
implied by the other:

* the execution is claimed against the decision/action the approval is bound to
  (:func:`load_approval_binding`) — a second, freshly persisted decision would
  not be the approved one; and
* the request being resumed is the request that was approved
  (:func:`assert_action_matches_approved`) — otherwise an approval obtained for
  a harmless operation could be presented while asking for a different one.
"""

# The repository retains CRLF in this long-lived module on Windows; incremental
# patches may be LF until Git's configured checkout normalization runs.
# pylint: disable=mixed-line-endings

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

from voscus.db.serialization import dumps_json

__all__ = [
    "ApprovalAuthorizationError",
    "ApprovalNotAuthorizableError",
    "ApprovalRejectedForAuthorizationError",
    "ApprovalCancelledForAuthorizationError",
    "ApprovalAlreadyConsumedError",
    "ApprovalSupersededError",
    "ApprovalExpiredForAuthorizationError",
    "ApprovalBindingMismatchError",
    "ApprovalProvenanceError",
    "ApprovalConditionsUnsupportedError",
    "ApprovalPolicyMismatchError",
    "ApprovalBinding",
    "ConsumedApproval",
    "AUTHENTICATED_IDENTITY_SOURCE",
    "load_approval_binding",
    "assert_action_matches_approved",
    "verify_approval_is_authorizable",
    "consume_approval_for_execution",
    "assert_consumed_binding",
    "recover_consumed_approval",
    "ApprovalCapabilityUnrecoverableError",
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


class ApprovalRejectedForAuthorizationError(ApprovalNotAuthorizableError):
    """The persisted approval was explicitly rejected by its reviewer."""

    code = "execution_rejected"


class ApprovalCancelledForAuthorizationError(ApprovalNotAuthorizableError):
    """The persisted approval was cancelled before it could authorize work."""

    code = "execution_cancelled"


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
class ApprovalBinding:
    """The decision and action an approval was granted for.

    A resumed operation must be claimed against THESE ids, never against a
    freshly persisted decision: the approval is bound to one decision, and
    ``ExecutionService`` separately requires an execution carrying an
    ``approval_id`` to reference that same ESCALATE decision.
    """

    approval_id: str
    decision_id: str
    action_id: str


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


def _require_action_binding(row: sqlite3.Row, action_id: str) -> None:
    """Bind an approval to the action being executed. FAILS CLOSED.

    ``decision_action_id`` comes from a LEFT JOIN onto ``decisions``. This used
    to read ``if row["decision_action_id"] is not None and ... != action_id``,
    so a NULL — the join finding nothing — skipped the action binding entirely
    and any action could be executed under the approval. That is the same
    fail-open shape as the old policy-version check.

    NULL is not unreachable. ``escalations.decision_id`` is NOT NULL with a
    foreign key to ``decisions``, and ``decisions.action_id`` is NOT NULL, so a
    NULL here means the escalation references a decision that does not exist.
    SQLite enforces foreign keys per connection and the pragma defaults to OFF,
    so anything reaching the database outside ``connect_db`` can leave a row
    dangling. Missing linkage is now a refusal, not a waiver.
    """
    bound = row["decision_action_id"]
    if bound is None:
        raise ApprovalBindingMismatchError(
            "approval's decision does not resolve to a persisted action, so the "
            "approval cannot be bound to the action being executed"
        )
    if bound != action_id:
        raise ApprovalBindingMismatchError(
            "approval's decision belongs to a different action"
        )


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
    active_policy_version: str,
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
    if row["status"] == "rejected":
        raise ApprovalRejectedForAuthorizationError("approval was rejected")
    if row["status"] == "cancelled":
        raise ApprovalCancelledForAuthorizationError("approval was cancelled")
    if row["status"] == "expired":
        raise ApprovalExpiredForAuthorizationError("approval expired before use")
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
    _require_action_binding(row, action_id)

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
    # under another.
    #
    # FAILS CLOSED. This used to be guarded by `if active_policy_version is not
    # None`, and the parameter defaulted to None — so a caller that could not
    # determine the active policy silently disabled the entire check, and all
    # three call sites reached it through `getattr(..., None)`. Missing policy
    # information is now a refusal, not a waiver: an approval that cannot be
    # bound to a policy cannot authorize anything.
    if not active_policy_version:
        raise ApprovalPolicyMismatchError(
            "the active policy version is unavailable, so this approval cannot "
            "be bound to a policy and must not authorize an execution"
        )
    recorded = row["policy_version"]
    if not recorded:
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


def load_approval_binding(
    conn: sqlite3.Connection, approval_id: str
) -> ApprovalBinding:
    """Return the decision/action an approval was granted for.

    Read-only, and deliberately says nothing about whether the approval may be
    spent — :func:`consume_approval_for_execution` remains the only thing that
    decides that. This exists so a resumed operation can be claimed against the
    ids the approval is bound to instead of persisting a second decision.
    """
    row = _load_row(conn, approval_id)
    if row is None:
        raise ApprovalNotAuthorizableError(f"no approval {approval_id!r}")
    if row["decision_id"] is None or row["decision_action_id"] is None:
        raise ApprovalBindingMismatchError(
            "approval is not bound to a persisted decision and action"
        )
    return ApprovalBinding(
        approval_id=approval_id,
        decision_id=str(row["decision_id"]),
        action_id=str(row["decision_action_id"]),
    )


# The canonical identity of a request. ``id``/``timestamp`` are excluded on
# purpose: they differ on every rebuild and say nothing about WHAT is being done.
_ACTION_IDENTITY_FIELDS: Final[tuple[str, ...]] = (
    "agent_id",
    "action_type",
    "target_system",
    "target_resource",
)


def assert_action_matches_approved(
    conn: sqlite3.Connection, *, action_id: str, action: Any
) -> None:
    """Refuse a resumed operation that is not the one that was approved.

    Without this, a caller could obtain an approval for a harmless operation
    and then present that ``approval_id`` while requesting a different one:
    the approval binds a decision, and the decision binds an action, but
    nothing would tie the *incoming request* to either. Comparing the rebuilt
    canonical action against the persisted row closes that gap.

    The comparison is only as strong as the action is descriptive, which is why
    the guarded connectors put their ``request_fingerprint`` and
    ``assessment_fingerprint`` in the payload: an approved write resumed with
    different content, or an approved delete resumed against changed state,
    differs here rather than serializing identically.

    ``payload`` is compared through :func:`dumps_json`, the same deterministic
    encoder ``record_action`` wrote the row with, so equal payloads always
    produce equal text.
    """
    row = conn.execute(
        "SELECT agent_id, action_type, target_system, target_resource, payload_json "
        "FROM actions WHERE action_id = ?",
        (action_id,),
    ).fetchone()
    if row is None:
        raise ApprovalBindingMismatchError(
            f"the approved action {action_id!r} no longer exists"
        )
    fresh = action.to_dict()
    approved = tuple(row[field] for field in _ACTION_IDENTITY_FIELDS) + (
        row["payload_json"],
    )
    resumed = tuple(fresh[field] for field in _ACTION_IDENTITY_FIELDS) + (
        dumps_json(fresh["payload"]),
    )
    if approved != resumed:
        raise ApprovalBindingMismatchError(
            "the resumed request is not the operation that was approved"
        )


def verify_approval_is_authorizable(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection,
    *,
    approval_id: str,
    decision_id: str,
    action_id: str,
    active_policy_version: str,
    now: datetime | None = None,
) -> None:
    """Raise the specific reason this approval may not authorize, or return.

    Read-only and advisory: it decides nothing. The compare-and-swap in
    :func:`consume_approval_for_execution` remains the sole arbiter, and re-runs
    every check this one made.

    It exists so a caller can fail EARLY, before claiming an execution row. Left
    to the claim, a pending or self-asserted approval surfaces as an
    ``ExecutionService`` authorization error — correct, but it names the
    execution rather than the reason the approval was unusable.
    """
    row = _load_row(conn, approval_id)
    if row is None:
        raise ApprovalNotAuthorizableError(f"no approval {approval_id!r}")
    _verify(
        row, decision_id=decision_id, action_id=action_id,
        active_policy_version=active_policy_version, now=now or datetime.now(UTC),
    )


def consume_approval_for_execution(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection,
    *,
    approval_id: str,
    decision_id: str,
    action_id: str,
    capability_id: str,
    execution_id: str,
    active_policy_version: str,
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


class ApprovalCapabilityUnrecoverableError(ApprovalAuthorizationError):
    """The approval was spent on an execution that has already moved on."""

    code = "approval_capability_unrecoverable"


# Execution statuses from which a capability may safely be re-minted. AUTHORIZED
# is the only one: the execution is claimed but has NOT started, so nothing has
# been dispatched and re-issuing the token grants no authority that was not
# already durably granted.
_RECOVERABLE_EXECUTION_STATUS: Final[str] = "authorized"

# Connector capability identifiers. Only an identifier minted by a connector's
# capability chain carries this prefix; the Execution HTTP API records an
# ``api_authorization_*`` marker instead, because no bearer token is minted
# there. See :func:`recover_consumed_approval` for why the distinction is
# load-bearing rather than cosmetic.
_CAPABILITY_ID_PREFIX: Final[str] = "cap_"


def assert_consumed_binding(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection,
    *,
    approval_id: str,
    decision_id: str,
    action_id: str,
    active_policy_version: str,
    expected_execution_id: str | None,
) -> ConsumedApproval:
    """Re-apply every authorization check to an ALREADY-consumed approval.

    Both entry points into a spent approval share this ladder, so neither can
    drift from the checks that granting the authority in the first place
    applied: :func:`recover_consumed_approval` (capability re-mint after a crash)
    and the execution-authorization service (idempotent re-authorization of the
    Execution the approval is already bound to).

    ``expected_execution_id`` is REQUIRED and nullable rather than defaulted, so
    a caller cannot forget the final comparison by omission. Pass the Execution
    that must own this binding, or ``None`` to accept whatever the row records
    (the discovery case, used when the caller is asking *which* Execution won).

    WHAT THIS DOES NOT CHECK is the bound execution's status. Whether re-granting
    is safe depends on what the caller intends to do with the result — re-minting
    a bearer token is only safe before dispatch, while re-reporting an existing
    authorization is safe whenever the Execution is still AUTHORIZED. Each caller
    establishes that itself before calling.

    Returns the re-derived :class:`ConsumedApproval`. Raises the specific
    :class:`ApprovalAuthorizationError` subclass on the first failed check.
    """
    row = _load_row(conn, approval_id)
    if row is None:
        raise ApprovalNotAuthorizableError(f"no approval {approval_id!r}")
    if row["authorization_consumed_at"] is None:
        raise ApprovalNotAuthorizableError(
            f"approval {approval_id!r} is not consumed"
        )
    if row["authorization_superseded_at"] is not None:
        raise ApprovalSupersededError(
            f"approval was superseded: {row['authorization_superseded_reason']}"
        )
    # Binding and policy still have to hold: this re-grants authority, so it
    # applies every check that granting it in the first place would.
    if row["decision_id"] != decision_id:
        raise ApprovalBindingMismatchError("approval belongs to a different decision")
    _require_action_binding(row, action_id)
    if row["identity_source"] != AUTHENTICATED_IDENTITY_SOURCE:
        raise ApprovalProvenanceError(
            f"reviewer provenance is {row['identity_source']!r}; only "
            f"{AUTHENTICATED_IDENTITY_SOURCE!r} may authorize an execution"
        )
    if not active_policy_version or row["policy_version"] != active_policy_version:
        raise ApprovalPolicyMismatchError(
            "the policy changed since this approval was consumed; its authority "
            "cannot be re-issued"
        )
    if expected_execution_id is not None and (
        row["authorization_execution_id"] != expected_execution_id
    ):
        raise ApprovalBindingMismatchError(
            "the approval is bound to a different execution"
        )
    execution_id = row["authorization_execution_id"]
    capability_id = row["authorization_capability_id"]
    if not execution_id or not capability_id:
        # The CHECK constraint on escalations makes this unreachable; treated as
        # unrecoverable rather than assumed away.
        raise ApprovalCapabilityUnrecoverableError(
            "the approval is consumed but records no execution or capability"
        )
    return ConsumedApproval(
        _CONSTRUCTION_TOKEN,
        approval_id=approval_id,
        decision_id=decision_id,
        action_id=action_id,
        reviewer=str(row["reviewer"]),
        identity_source=str(row["identity_source"]),
        capability_id=str(capability_id),
        execution_id=str(execution_id),
        consumed_at=str(row["authorization_consumed_at"]),
    )


def recover_consumed_approval(
    conn: sqlite3.Connection,
    *,
    approval_id: str,
    decision_id: str,
    action_id: str,
    active_policy_version: str,
) -> tuple[ConsumedApproval, str] | None:
    """Re-issue the token for an approval spent on an execution that never ran.

    Closes the post-commit capability-mint window. The consumption and the
    execution claim commit together, but the capability itself is a
    process-local object minted AFTER that commit — so a crash in between leaves
    a spent approval and an authorized execution with no capability, and the
    single-use CAS then refuses every retry. The operation is stuck forever with
    its authority already spent.

    A capability cannot be made durable alongside the consumption: it lives in
    an in-process registry, and persisting one would put a bearer token at rest.
    So the recovery is idempotent re-minting rather than atomicity.

    WHAT MAKES THIS SAFE is the execution status. Re-minting is permitted only
    while the execution is ``authorized`` — claimed, but never started, so no
    dispatch can have occurred. The moment it reaches ``executing`` or a
    terminal state the side effect may already have happened, and re-issuing a
    capability could produce a second one; that case raises instead. The
    execution row IS the durable state marker, so no extra column is invented to
    duplicate what it already records.

    The re-issued token carries the ORIGINAL ``capability_id`` recorded at
    consumption, so the escalation row, the execution metadata and the
    capability continue to name the same thing. That is also why an approval
    consumed through the Execution HTTP API is NOT recoverable here: it recorded
    an ``api_authorization_*`` marker, never a connector capability, and turning
    that marker into a bearer token would mint authority the API deliberately
    never issued.

    Returns ``(consumed_approval, execution_id)`` when recovery applies, or
    ``None`` when this approval was never consumed (the caller should claim
    normally). Raises when the approval was consumed but is unrecoverable.
    """
    probe = _load_row(conn, approval_id)
    if probe is None:
        raise ApprovalNotAuthorizableError(f"no approval {approval_id!r}")
    if probe["authorization_consumed_at"] is None:
        return None  # never spent: the caller claims normally

    consumed = assert_consumed_binding(
        conn,
        approval_id=approval_id,
        decision_id=decision_id,
        action_id=action_id,
        active_policy_version=active_policy_version,
        # Recovery DISCOVERS which execution won rather than asserting one.
        expected_execution_id=None,
    )

    if not consumed.capability_id.startswith(_CAPABILITY_ID_PREFIX):
        # An Execution HTTP API authorization records a marker, not a capability.
        # Re-minting from it would create a bearer token for an authorization
        # that never had one — the API grants no capability by design.
        raise ApprovalCapabilityUnrecoverableError(
            f"approval records {consumed.capability_id!r}, which is not a "
            f"connector capability ({_CAPABILITY_ID_PREFIX!r} prefix): it was "
            "authorized through the Execution API and has no capability to re-issue"
        )

    status_row = conn.execute(
        "SELECT status FROM executions WHERE execution_id = ?",
        (consumed.execution_id,),
    ).fetchone()
    if status_row is None:
        raise ApprovalCapabilityUnrecoverableError(
            f"approval names execution {consumed.execution_id!r}, which does not exist"
        )
    status = status_row[0]
    if status != _RECOVERABLE_EXECUTION_STATUS:
        raise ApprovalCapabilityUnrecoverableError(
            f"execution {consumed.execution_id!r} is {status!r}, not "
            f"{_RECOVERABLE_EXECUTION_STATUS!r}: it may already have dispatched, "
            "so its capability must not be re-issued"
        )

    return (consumed, consumed.execution_id)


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
