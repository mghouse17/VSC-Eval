"""The operation ledger: claim, lease, fence, resume, replay.

One durable record per governed operation. The atomic INSERT is the authority —
whoever wins it owns the operation — so there is no find-then-create anywhere
here.

Four boundaries govern this module. They are stated once, and the code below
does not quietly relax them.

Boundary A — what may be stored
    Safe metadata and digests only. Raw mutation content never enters the
    ledger. :func:`safe_outcome_envelope` enforces a field allowlist and strips
    exception messages down to a class name and a typed code.

Boundary B — what "restart-resumable" means
    The ledger makes an operation's LIFECYCLE resumable and its OUTCOME
    replayable. It does not make an approved-but-undispatched operation
    completable without the original caller: a resuming caller must resupply the
    content, which is accepted only if it matches the stored ``request_digest``.
    If no caller returns, the row ages to ``abandoned`` — not ``unknown``,
    because nothing was dispatched.

Boundary C — what fencing does and does not guarantee
    Re-validating a token immediately before dispatch does NOT close the
    validate-to-call race; another process can fence the owner inside that
    window. What is guaranteed is that no REPLACEMENT owner also dispatches: an
    owner that reached ``execution_claimed`` may still dispatch, any new owner
    encountering ``execution_claimed`` or later must record ``unknown`` and
    never dispatch, the stale owner's terminal write is rejected by the fencing
    CAS, and reconciliation decides the real outcome from remote evidence.

Boundary D — deterministic failure vs transient infrastructure failure
    A deterministic failure (validation, payload safety, authorization denial,
    stale policy) is terminal ``request_failed`` and replays. A transient
    infrastructure failure is NOT terminal: the owner releases ownership with
    :func:`release`, leaving ``status`` at the last durably-reached state, and
    the next attempt fences and resumes. Conflating the two would let one
    database hiccup permanently poison an idempotency key.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Final, Mapping

__all__ = [
    "DEFAULT_PROJECT_SCOPE",
    "LEGACY_PROJECT_SCOPE",
    "RESERVED_SCOPE_PREFIXES",
    "LedgerStatus",
    "ACTIVE_STATUSES",
    "TERMINAL_STATUSES",
    "REPLAYABLE_STATUSES",
    "RECLAIMABLE_STATUSES",
    "PRE_DISPATCH_STATUSES",
    "ALLOWED_TRANSITIONS",
    "LedgerRow",
    "LedgerError",
    "LedgerConflictError",
    "LedgerStaleOwnerError",
    "LedgerTransitionError",
    "ReservedScopeError",
    "normalize_project_scope",
    "lookup_project_scope",
    "recovery_reference",
    "list_recovery_candidates",
    "find_recovery_candidate",
    "validate_not_reserved",
    "safe_outcome_envelope",
    "claim",
    "load",
    "transition",
    "release",
    "heartbeat",
    "fence",
    "restart_abandoned",
    "sweep_expired_leases",
]

DEFAULT_PROJECT_SCOPE: Final[str] = "__default__"
LEGACY_PROJECT_SCOPE: Final[str] = "__legacy__"

# Internal namespaces a caller-supplied identifier may never occupy. Enforced at
# the validation boundary so the sentinels above, and the operator identities in
# the approval layer, are genuinely unreachable rather than merely assumed to be.
RESERVED_SCOPE_PREFIXES: Final[tuple[str, ...]] = (
    "legacy:",
    "shared:",
    "system:",
    "internal:",
)

_TS_FORMAT = "%Y-%m-%d %H:%M:%S"


class LedgerStatus:
    """Processing state. Deliberately separate from the policy outcome."""

    CLAIMED = "claimed"
    EVALUATED = "evaluated"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    APPROVED_AWAITING_RESUME = "approved_awaiting_resume"
    EXECUTION_CLAIMED = "execution_claimed"
    EXECUTING = "executing"
    RESPONDED = "responded"
    REQUEST_FAILED = "request_failed"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    UNKNOWN = "unknown"
    ABANDONED = "abandoned"


ACTIVE_STATUSES: Final[frozenset[str]] = frozenset({
    LedgerStatus.CLAIMED,
    LedgerStatus.EVALUATED,
    LedgerStatus.AWAITING_APPROVAL,
    LedgerStatus.APPROVED,
    LedgerStatus.APPROVED_AWAITING_RESUME,
    LedgerStatus.EXECUTION_CLAIMED,
    LedgerStatus.EXECUTING,
})

TERMINAL_STATUSES: Final[frozenset[str]] = frozenset({
    LedgerStatus.RESPONDED,
    LedgerStatus.REQUEST_FAILED,
    LedgerStatus.SUCCEEDED,
    LedgerStatus.FAILED,
    LedgerStatus.UNKNOWN,
    LedgerStatus.ABANDONED,
})

# Deterministic terminals: a retry replays the stored envelope.
REPLAYABLE_STATUSES: Final[frozenset[str]] = frozenset({
    LedgerStatus.RESPONDED,
    LedgerStatus.REQUEST_FAILED,
    LedgerStatus.SUCCEEDED,
    LedgerStatus.FAILED,
})

# Nothing was dispatched, so the key may be claimed again as a fresh attempt.
# UNKNOWN is deliberately absent: dispatch is ambiguous there and re-claiming
# could duplicate a completed side effect.
RECLAIMABLE_STATUSES: Final[frozenset[str]] = frozenset({LedgerStatus.ABANDONED})

# States strictly BEFORE the execution claim. Only these may resume
# automatically after an owner is lost (Boundary C).
PRE_DISPATCH_STATUSES: Final[frozenset[str]] = frozenset({
    LedgerStatus.CLAIMED,
    LedgerStatus.EVALUATED,
    LedgerStatus.AWAITING_APPROVAL,
    LedgerStatus.APPROVED,
    LedgerStatus.APPROVED_AWAITING_RESUME,
})

ALLOWED_TRANSITIONS: Final[dict[str, frozenset[str]]] = {
    LedgerStatus.CLAIMED: frozenset({
        LedgerStatus.EVALUATED,
        LedgerStatus.REQUEST_FAILED,
        LedgerStatus.ABANDONED,
    }),
    LedgerStatus.EVALUATED: frozenset({
        LedgerStatus.RESPONDED,          # decision-only request, or BLOCK
        LedgerStatus.AWAITING_APPROVAL,  # ESCALATE
        LedgerStatus.EXECUTION_CLAIMED,  # ALLOW / WARN
        LedgerStatus.REQUEST_FAILED,
        LedgerStatus.ABANDONED,
    }),
    LedgerStatus.AWAITING_APPROVAL: frozenset({
        LedgerStatus.APPROVED,
        LedgerStatus.RESPONDED,          # rejected / cancelled / expired
        LedgerStatus.REQUEST_FAILED,
    }),
    LedgerStatus.APPROVED: frozenset({
        LedgerStatus.EXECUTION_CLAIMED,
        LedgerStatus.APPROVED_AWAITING_RESUME,
    }),
    LedgerStatus.APPROVED_AWAITING_RESUME: frozenset({
        LedgerStatus.EXECUTION_CLAIMED,
        LedgerStatus.ABANDONED,
    }),
    LedgerStatus.EXECUTION_CLAIMED: frozenset({
        LedgerStatus.EXECUTING,
        LedgerStatus.UNKNOWN,            # owner lost at or after the claim
    }),
    LedgerStatus.EXECUTING: frozenset({
        LedgerStatus.SUCCEEDED,
        LedgerStatus.FAILED,
        LedgerStatus.UNKNOWN,
    }),
    # Two edges leave a terminal state, both deliberate and both audited:
    # reconciliation resolves an ambiguous dispatch with evidence, and an
    # abandoned attempt (known NOT dispatched) may be restarted.
    LedgerStatus.UNKNOWN: frozenset({LedgerStatus.SUCCEEDED, LedgerStatus.FAILED}),
    LedgerStatus.ABANDONED: frozenset({LedgerStatus.CLAIMED}),
    LedgerStatus.RESPONDED: frozenset(),
    LedgerStatus.REQUEST_FAILED: frozenset(),
    LedgerStatus.SUCCEEDED: frozenset(),
    LedgerStatus.FAILED: frozenset(),
}


class LedgerError(RuntimeError):
    """Base class for operation-ledger failures."""

    code = "ledger_error"


class LedgerConflictError(LedgerError):
    """The same key was reused with a materially different request."""

    code = "idempotency_key_conflict"


class LedgerStaleOwnerError(LedgerError):
    """The caller's fencing token is no longer current; it has been replaced."""

    code = "stale_ledger_owner"


class LedgerTransitionError(LedgerError):
    """The requested state transition is not permitted."""

    code = "invalid_ledger_transition"


class ReservedScopeError(ValueError):
    """A caller-supplied identifier collides with an internal namespace."""


def normalize_project_scope(project_id: str | None) -> str:
    """Normalize CALLER-SUPPLIED project input, rejecting reserved namespaces.

    Every key column is NOT NULL because a NULL in a SQLite uniqueness
    constraint permits duplicate otherwise-identical rows, which would silently
    defeat deduplication for exactly the callers that supply no project.

    Use this at the entry boundary only. Reads take :func:`lookup_project_scope`
    instead: a value that has already been normalized is by definition allowed
    to be a reserved sentinel, and re-validating it would make the ledger unable
    to read back its own rows.
    """
    if project_id is None or not str(project_id).strip():
        return DEFAULT_PROJECT_SCOPE
    return validate_not_reserved(str(project_id).strip(), field="project_id")


def lookup_project_scope(project_id: str | None) -> str:
    """Normalize a project scope for a READ, without rejecting sentinels."""
    if project_id is None or not str(project_id).strip():
        return DEFAULT_PROJECT_SCOPE
    return str(project_id).strip()


def validate_not_reserved(value: str, *, field: str) -> str:
    """Reject a caller-supplied value that occupies an internal namespace."""
    lowered = value.lower()
    if lowered.startswith("__") and lowered.endswith("__"):
        raise ReservedScopeError(
            f"{field} must not use the reserved __*__ form: {value!r}"
        )
    for prefix in RESERVED_SCOPE_PREFIXES:
        if lowered.startswith(prefix):
            raise ReservedScopeError(
                f"{field} must not use the reserved {prefix!r} namespace: {value!r}"
            )
    return value


# ---------------------------------------------------------------------------
# Safe outcome envelope (Boundary A)
# ---------------------------------------------------------------------------

_ENVELOPE_FIELDS: Final[frozenset[str]] = frozenset({
    "kind",             # "result" | "error"
    "status_code",      # HTTP status, where the operation had one
    "error_code",       # typed, stable code
    "error_class",      # exception CLASS name only
    "result",           # already-safe normalized result body
    "action_id",
    "decision_id",
    "approval_id",
    "execution_id",
    "policy_outcome",
    "approval_outcome",
})


def safe_outcome_envelope(**fields: Any) -> dict[str, Any]:
    """Build a replayable outcome envelope, rejecting anything off the allowlist.

    Replay must cover success, typed exceptions and non-2xx alike — a retry that
    only replays 200s would re-run the work behind a 4xx.

    Exception MESSAGES are never accepted. They routinely carry paths, payload
    fragments and upstream detail, and this row is durable. The class name and a
    typed code are enough to reconstruct the same failure for the caller.
    """
    unknown = sorted(set(fields) - _ENVELOPE_FIELDS)
    if unknown:
        raise LedgerError(
            f"outcome envelope may not carry {unknown}; "
            f"allowed fields are {sorted(_ENVELOPE_FIELDS)}"
        )
    return {key: value for key, value in fields.items() if value is not None}


# ---------------------------------------------------------------------------
# Rows
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
# pylint: disable=too-many-instance-attributes
class LedgerRow:
    """One ledger row (safe metadata only)."""

    principal_id: str
    project_id: str
    operation: str
    idempotency_key: str
    request_fingerprint: str
    request_digest: str | None
    actor_id: str
    resource: str | None
    status: str
    policy_outcome: str | None
    approval_outcome: str | None
    action_id: str | None
    decision_id: str | None
    approval_id: str | None
    execution_id: str | None
    lease_owner: str | None
    lease_expires_at: str | None
    heartbeat_at: str | None
    fencing_token: int
    attempt_count: int
    abandon_deadline: str | None
    reconciled_at: str | None
    external_correlation_id: str | None
    external_state_evidence_json: str | None
    outcome_envelope_json: str | None

    @property
    def is_terminal(self) -> bool:
        return self.status in TERMINAL_STATUSES

    @property
    def is_replayable(self) -> bool:
        return self.status in REPLAYABLE_STATUSES

    @property
    def is_reclaimable(self) -> bool:
        return self.status in RECLAIMABLE_STATUSES

    @property
    def outcome_envelope(self) -> dict[str, Any] | None:
        if not self.outcome_envelope_json:
            return None
        try:
            return json.loads(self.outcome_envelope_json)
        except json.JSONDecodeError:
            return None

    @property
    def external_state_evidence(self) -> dict[str, Any] | None:
        if not self.external_state_evidence_json:
            return None
        try:
            return json.loads(self.external_state_evidence_json)
        except json.JSONDecodeError:
            return None

    def lease_is_live(self, now: datetime) -> bool:
        """Whether an owner still holds this row.

        A terminal row has no owner. An active row with no expiry is treated as
        ownerless: an owner that never set one cannot be presumed alive.
        """
        if self.status in TERMINAL_STATUSES or not self.lease_expires_at:
            return False
        return _parse_ts(self.lease_expires_at) > now

    def may_resume_automatically(self) -> bool:
        """Whether a replacement owner may take over and continue.

        Only strictly before the execution claim. At ``execution_claimed`` or
        later the previous owner may already have dispatched, so ``unknown`` is
        the only conservative answer absent connector proof (Boundary C).
        """
        return self.status in PRE_DISPATCH_STATUSES


_COLUMNS = (
    "principal_id, project_id, operation, idempotency_key, request_fingerprint, "
    "request_digest, actor_id, resource, status, policy_outcome, approval_outcome, "
    "action_id, decision_id, approval_id, execution_id, lease_owner, "
    "lease_expires_at, heartbeat_at, fencing_token, attempt_count, "
    "abandon_deadline, reconciled_at, external_correlation_id, "
    "external_state_evidence_json, outcome_envelope_json"
)


def _row(record: sqlite3.Row | tuple) -> LedgerRow:
    values = tuple(record)
    return LedgerRow(*values)  # column order matches _COLUMNS


def _parse_ts(value: str) -> datetime:
    return datetime.strptime(value, _TS_FORMAT).replace(tzinfo=timezone.utc)


def _format_ts(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime(_TS_FORMAT)


@dataclass(frozen=True)
class ClaimResult:
    """Outcome of an attempted claim."""

    row: LedgerRow
    owned: bool
    replayed: bool = False
    resumed: bool = False


# ---------------------------------------------------------------------------
# Operations
# ---------------------------------------------------------------------------


def claim(  # pylint: disable=too-many-arguments,too-many-locals
    conn: sqlite3.Connection,
    *,
    principal_id: str,
    project_id: str | None,
    operation: str,
    idempotency_key: str,
    request_fingerprint: str,
    actor_id: str,
    request_digest: str | None = None,
    resource: str | None = None,
    lease_owner: str,
    lease_seconds: int = 300,
    abandon_seconds: int = 86_400,
    now: datetime | None = None,
) -> ClaimResult:
    """Attempt to own this operation. The atomic INSERT decides.

    Returns ``owned=True`` for the winner. A loser gets the existing row with
    ``owned=False`` and one of:

    * ``replayed=True``  — a deterministic terminal; replay its envelope.
    * ``resumed=True``   — the previous owner is gone and the row is strictly
      before the execution claim, so this caller has fenced it and now owns it.
    * neither            — the row is genuinely in progress under a live lease,
      or is ``unknown`` (dispatch ambiguous, blocked pending reconciliation).

    Raises :class:`LedgerConflictError` when the same key arrives with a
    different request fingerprint.
    """
    scope = normalize_project_scope(project_id)
    validate_not_reserved(principal_id, field="principal_id")
    moment = now or datetime.now(timezone.utc)
    key = (scope, operation, idempotency_key)

    try:
        conn.execute(
            f"INSERT INTO operation_ledger ({_COLUMNS}) "
            f"VALUES ({', '.join('?' * 25)})",
            (
                principal_id, scope, operation, idempotency_key,
                request_fingerprint, request_digest, actor_id, resource,
                LedgerStatus.CLAIMED, None, None,
                None, None, None, None,
                lease_owner,
                _format_ts(moment + timedelta(seconds=lease_seconds)),
                _format_ts(moment),
                1, 1,
                _format_ts(moment + timedelta(seconds=abandon_seconds)),
                None, None, None, None,
            ),
        )
    except sqlite3.IntegrityError:
        existing = load(
            conn, principal_id=principal_id, project_id=scope,
            operation=operation, idempotency_key=idempotency_key,
        )
        if existing is None:  # pragma: no cover - lost then vanished
            raise LedgerError("ledger claim lost") from None
        if existing.request_fingerprint != request_fingerprint:
            raise LedgerConflictError(
                "idempotency key reused with a different request"
            ) from None
        return _resolve_existing(
            conn, existing, lease_owner=lease_owner, lease_seconds=lease_seconds,
            now=moment,
        )

    fresh = load(
        conn, principal_id=principal_id, project_id=scope,
        operation=operation, idempotency_key=idempotency_key,
    )
    assert fresh is not None
    del key
    return ClaimResult(row=fresh, owned=True)


def _resolve_existing(
    conn: sqlite3.Connection,
    existing: LedgerRow,
    *,
    lease_owner: str,
    lease_seconds: int,
    now: datetime,
) -> ClaimResult:
    """Decide what a losing claimant gets: a replay, a resume, or a wait."""
    if existing.is_replayable:
        return ClaimResult(row=existing, owned=False, replayed=True)
    if existing.is_reclaimable:
        restarted = restart_abandoned(
            conn, existing, lease_owner=lease_owner,
            lease_seconds=lease_seconds, now=now,
        )
        return ClaimResult(row=restarted, owned=True, resumed=True)
    if existing.status == LedgerStatus.UNKNOWN:
        # Dispatch is ambiguous. Re-claiming could duplicate a completed side
        # effect, so the key stays blocked until reconciliation resolves it.
        return ClaimResult(row=existing, owned=False)
    if existing.lease_is_live(now):
        return ClaimResult(row=existing, owned=False)
    if not existing.may_resume_automatically():
        # Ownerless at or after the execution claim: the previous owner may
        # already have dispatched (Boundary C).
        moved = transition(
            conn, existing, to_status=LedgerStatus.UNKNOWN,
            expected_fencing_token=existing.fencing_token, now=now,
        )
        return ClaimResult(row=moved, owned=False)
    fenced = fence(
        conn, existing, lease_owner=lease_owner,
        lease_seconds=lease_seconds, now=now,
    )
    return ClaimResult(row=fenced, owned=True, resumed=True)


def load(
    conn: sqlite3.Connection,
    *,
    principal_id: str,
    project_id: str | None,
    operation: str,
    idempotency_key: str,
) -> LedgerRow | None:
    """Read one ledger row, or None.

    Uses the non-validating scope resolver: this is a read, and the stored value
    may legitimately be a reserved sentinel written by an earlier normalization.
    """
    scope = lookup_project_scope(project_id)
    record = conn.execute(
        f"SELECT {_COLUMNS} FROM operation_ledger "
        "WHERE principal_id = ? AND project_id = ? AND operation = ? "
        "AND idempotency_key = ?",
        (principal_id, scope, operation, idempotency_key),
    ).fetchone()
    return _row(record) if record is not None else None


def _reload(conn: sqlite3.Connection, row: LedgerRow) -> LedgerRow:
    fresh = load(
        conn, principal_id=row.principal_id, project_id=row.project_id,
        operation=row.operation, idempotency_key=row.idempotency_key,
    )
    assert fresh is not None
    return fresh


def transition(  # pylint: disable=too-many-arguments,too-many-locals
    conn: sqlite3.Connection,
    row: LedgerRow,
    *,
    to_status: str,
    expected_fencing_token: int,
    policy_outcome: str | None = None,
    approval_outcome: str | None = None,
    action_id: str | None = None,
    decision_id: str | None = None,
    approval_id: str | None = None,
    execution_id: str | None = None,
    external_correlation_id: str | None = None,
    external_state_evidence: Mapping[str, Any] | None = None,
    outcome_envelope: Mapping[str, Any] | None = None,
    lease_seconds: int | None = None,
    now: datetime | None = None,
) -> LedgerRow:
    """Move the row to ``to_status`` under compare-and-swap.

    The CAS covers BOTH the current status and the fencing token, so a stale
    owner cannot write even if it wakes mid-dispatch. Every field is optional
    and only overwrites when supplied — a transition never blanks linkage it was
    not given.
    """
    allowed = ALLOWED_TRANSITIONS.get(row.status, frozenset())
    if to_status not in allowed:
        raise LedgerTransitionError(
            f"{row.status!r} -> {to_status!r} is not a permitted ledger transition"
        )
    moment = now or datetime.now(timezone.utc)
    terminal = to_status in TERMINAL_STATUSES

    if terminal:
        lease_expires = None
        heartbeat_ts = None
    elif lease_seconds is not None:
        lease_expires = _format_ts(moment + timedelta(seconds=lease_seconds))
        heartbeat_ts = _format_ts(moment)
    else:
        lease_expires = row.lease_expires_at
        heartbeat_ts = _format_ts(moment)

    cursor = conn.execute(
        """
        UPDATE operation_ledger
           SET status = ?,
               policy_outcome = COALESCE(?, policy_outcome),
               approval_outcome = COALESCE(?, approval_outcome),
               action_id = COALESCE(?, action_id),
               decision_id = COALESCE(?, decision_id),
               approval_id = COALESCE(?, approval_id),
               execution_id = COALESCE(?, execution_id),
               external_correlation_id = COALESCE(?, external_correlation_id),
               external_state_evidence_json =
                   COALESCE(?, external_state_evidence_json),
               outcome_envelope_json = COALESCE(?, outcome_envelope_json),
               lease_owner = CASE WHEN ? THEN NULL ELSE lease_owner END,
               lease_expires_at = ?,
               heartbeat_at = ?,
               reconciled_at = CASE WHEN ? THEN ? ELSE reconciled_at END
         WHERE principal_id = ? AND project_id = ? AND operation = ?
           AND idempotency_key = ?
           AND status = ? AND fencing_token = ?
        """,
        (
            to_status,
            policy_outcome, approval_outcome,
            action_id, decision_id, approval_id, execution_id,
            external_correlation_id,
            json.dumps(dict(external_state_evidence))
            if external_state_evidence is not None else None,
            json.dumps(dict(outcome_envelope))
            if outcome_envelope is not None else None,
            1 if terminal else 0,
            lease_expires, heartbeat_ts,
            1 if row.status == LedgerStatus.UNKNOWN else 0, _format_ts(moment),
            row.principal_id, row.project_id, row.operation, row.idempotency_key,
            row.status, expected_fencing_token,
        ),
    )
    if cursor.rowcount == 0:
        current = _reload(conn, row)
        if current.fencing_token != expected_fencing_token:
            raise LedgerStaleOwnerError(
                f"fencing token {expected_fencing_token} is stale; "
                f"current is {current.fencing_token}"
            )
        raise LedgerTransitionError(
            f"expected status {row.status!r} but found {current.status!r}"
        )
    return _reload(conn, row)


def release(
    conn: sqlite3.Connection,
    row: LedgerRow,
    *,
    expected_fencing_token: int,
    now: datetime | None = None,
) -> LedgerRow:
    """Give up ownership WITHOUT changing status (Boundary D).

    This is the disposition for a transient infrastructure failure. The status
    stays at the last durably-reached state and the next attempt fences and
    resumes from there. Writing a terminal status here instead would poison the
    idempotency key over a database hiccup.

    If this write itself fails, lease expiry produces the same outcome, so the
    release is an optimisation on top of a mechanism that does not depend on it.
    """
    del now
    cursor = conn.execute(
        """
        UPDATE operation_ledger
           SET lease_owner = NULL, lease_expires_at = NULL
         WHERE principal_id = ? AND project_id = ? AND operation = ?
           AND idempotency_key = ? AND fencing_token = ?
        """,
        (
            row.principal_id, row.project_id, row.operation,
            row.idempotency_key, expected_fencing_token,
        ),
    )
    if cursor.rowcount == 0:
        raise LedgerStaleOwnerError("cannot release: fencing token is stale")
    return _reload(conn, row)


def heartbeat(
    conn: sqlite3.Connection,
    row: LedgerRow,
    *,
    expected_fencing_token: int,
    lease_seconds: int = 300,
    now: datetime | None = None,
) -> LedgerRow:
    """Extend a live lease. Rejected once the owner has been fenced."""
    moment = now or datetime.now(timezone.utc)
    cursor = conn.execute(
        """
        UPDATE operation_ledger
           SET lease_expires_at = ?, heartbeat_at = ?
         WHERE principal_id = ? AND project_id = ? AND operation = ?
           AND idempotency_key = ? AND fencing_token = ? AND status IN (
               'claimed','evaluated','awaiting_approval','approved',
               'approved_awaiting_resume','execution_claimed','executing'
           )
        """,
        (
            _format_ts(moment + timedelta(seconds=lease_seconds)),
            _format_ts(moment),
            row.principal_id, row.project_id, row.operation,
            row.idempotency_key, expected_fencing_token,
        ),
    )
    if cursor.rowcount == 0:
        raise LedgerStaleOwnerError("cannot heartbeat: token stale or row terminal")
    return _reload(conn, row)


def fence(
    conn: sqlite3.Connection,
    row: LedgerRow,
    *,
    lease_owner: str,
    lease_seconds: int = 300,
    now: datetime | None = None,
) -> LedgerRow:
    """Take ownership of an ownerless active row, bumping the fencing token.

    The CAS on the observed token means exactly one of several racing
    replacements wins; the losers see a bumped token and back off.
    """
    if not row.may_resume_automatically():
        raise LedgerTransitionError(
            f"{row.status!r} is at or after the execution claim and must not be "
            "resumed automatically"
        )
    moment = now or datetime.now(timezone.utc)
    cursor = conn.execute(
        """
        UPDATE operation_ledger
           SET lease_owner = ?, lease_expires_at = ?, heartbeat_at = ?,
               fencing_token = fencing_token + 1
         WHERE principal_id = ? AND project_id = ? AND operation = ?
           AND idempotency_key = ? AND fencing_token = ? AND status = ?
        """,
        (
            lease_owner,
            _format_ts(moment + timedelta(seconds=lease_seconds)),
            _format_ts(moment),
            row.principal_id, row.project_id, row.operation,
            row.idempotency_key, row.fencing_token, row.status,
        ),
    )
    if cursor.rowcount == 0:
        raise LedgerStaleOwnerError("cannot fence: another owner won the race")
    return _reload(conn, row)


def restart_abandoned(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection,
    row: LedgerRow,
    *,
    lease_owner: str,
    lease_seconds: int = 300,
    abandon_seconds: int = 86_400,
    now: datetime | None = None,
) -> LedgerRow:
    """Restart an abandoned attempt as a fresh one (``abandoned -> claimed``).

    Safe only because ``abandoned`` means the row was ownerless STRICTLY BEFORE
    the execution claim — nothing was dispatched.

    The CAS requires the observed status, the observed fencing token AND the
    same request fingerprint, so two callers cannot both restart, and a
    different request cannot inherit the row. Every attempt-specific field is
    cleared. Clearing the prior attempt's linkage loses no history: each
    attempt's events remain in the hash-chained audit log with their own ids.
    """
    if row.status != LedgerStatus.ABANDONED:
        raise LedgerTransitionError(
            f"only an abandoned attempt may be restarted, not {row.status!r}"
        )
    moment = now or datetime.now(timezone.utc)
    cursor = conn.execute(
        """
        UPDATE operation_ledger
           SET status = 'claimed',
               attempt_count = attempt_count + 1,
               fencing_token = fencing_token + 1,
               lease_owner = ?, lease_expires_at = ?, heartbeat_at = ?,
               abandon_deadline = ?,
               policy_outcome = NULL, approval_outcome = NULL,
               action_id = NULL, decision_id = NULL,
               approval_id = NULL, execution_id = NULL,
               outcome_envelope_json = NULL,
               external_correlation_id = NULL,
               external_state_evidence_json = NULL,
               reconciled_at = NULL
         WHERE principal_id = ? AND project_id = ? AND operation = ?
           AND idempotency_key = ?
           AND status = 'abandoned'
           AND fencing_token = ?
           AND request_fingerprint = ?
        """,
        (
            lease_owner,
            _format_ts(moment + timedelta(seconds=lease_seconds)),
            _format_ts(moment),
            _format_ts(moment + timedelta(seconds=abandon_seconds)),
            row.principal_id, row.project_id, row.operation, row.idempotency_key,
            row.fencing_token, row.request_fingerprint,
        ),
    )
    if cursor.rowcount == 0:
        raise LedgerStaleOwnerError(
            "cannot restart: another caller restarted it, or the request differs"
        )
    return _reload(conn, row)


def sweep_expired_leases(
    conn: sqlite3.Connection, *, now: datetime | None = None, limit: int = 100
) -> list[LedgerRow]:
    """Return ownerless active rows whose lease has expired.

    Lease expiry is the ONLY signal that survives a crash which died before it
    could write any status, which is why leases exist at all. This function is
    read-only: what to do with each row is the reconciler's decision, and it
    differs by state (resume before the execution claim, ``unknown`` at or
    after it, ``abandoned`` past the deadline).
    """
    moment = _format_ts(now or datetime.now(timezone.utc))
    records = conn.execute(
        f"SELECT {_COLUMNS} FROM operation_ledger "
        "WHERE status IN ('claimed','evaluated','awaiting_approval','approved',"
        "'approved_awaiting_resume','execution_claimed','executing') "
        "AND (lease_expires_at IS NULL OR lease_expires_at <= ?) "
        "ORDER BY updated_at ASC LIMIT ?",
        (moment, int(limit)),
    ).fetchall()
    return [_row(record) for record in records]


def recovery_reference(row: LedgerRow) -> str:
    """Return an opaque stable reference without exposing the caller's key."""
    identity = "\0".join((
        row.principal_id, row.project_id, row.operation, row.idempotency_key,
    ))
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def list_recovery_candidates(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection, *, principal_id: str, project_id: str | None,
    status: str = "all", now: datetime | None = None, limit: int = 100,
) -> list[LedgerRow]:
    """List UNKNOWN or ownerless active rows in one principal/project scope."""
    if status not in {"all", "unknown", "stuck"}:
        raise ValueError("status must be all, unknown, or stuck")
    scope = lookup_project_scope(project_id)
    moment = _format_ts(now or datetime.now(timezone.utc))
    unknown = "status = 'unknown'"
    stuck = (
        "(status IN ('claimed','evaluated','awaiting_approval','approved',"
        "'approved_awaiting_resume','execution_claimed','executing') "
        "AND (lease_expires_at IS NULL OR lease_expires_at <= ?))"
    )
    predicate = {"all": f"({unknown} OR {stuck})", "unknown": unknown,
                 "stuck": stuck}[status]
    params: list[Any] = [principal_id, scope]
    if status in {"all", "stuck"}:
        params.append(moment)
    params.append(max(1, min(int(limit), 1000)))
    records = conn.execute(
        f"SELECT {_COLUMNS} FROM operation_ledger "
        f"WHERE principal_id = ? AND project_id = ? AND {predicate} "
        "ORDER BY updated_at ASC LIMIT ?",
        params,
    ).fetchall()
    return [_row(record) for record in records]


def find_recovery_candidate(
    conn: sqlite3.Connection, *, principal_id: str, project_id: str | None,
    reference: str, now: datetime | None = None,
) -> LedgerRow | None:
    """Resolve an opaque reference only inside the authenticated scope."""
    if not isinstance(reference, str) or len(reference) != 64:
        return None
    rows = list_recovery_candidates(
        conn, principal_id=principal_id, project_id=project_id,
        status="all", now=now, limit=1000,
    )
    for row in rows:
        if hmac.compare_digest(recovery_reference(row), reference):
            return row
    return None
