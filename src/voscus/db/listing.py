"""Typed list queries: ordering, filters, and keyset page mechanics.

This module holds the parts of a list read that must agree with each other or
the pagination is quietly wrong. Keeping them in one place is the point: the
normalization used to ORDER BY, the normalization used to compare a cursor, the
normalization used to bound a date filter, and the expression an index is built
on are **the same string**, not four implementations that happen to match today.

Ordering
--------
**One normalization, applied everywhere.** Stored timestamps come in two shapes:
ISO-8601 with an offset (service-written) and ``'YYYY-MM-DD HH:MM:SS'`` (SQLite's
``DEFAULT CURRENT_TIMESTAMP``). Ordering those as text is wrong in the direction
that matters -- ``' '`` (0x20) sorts before ``'T'`` (0x54), so a space-form 14:00
compares as earlier than an ISO 13:00. :data:`NORMALIZED_INSTANT` resolves both to
a real UTC instant, converting non-UTC offsets rather than relabelling them.

**Resolution is milliseconds.** ``%f`` yields ``SS.SSS``, so two values differing
only in microseconds tie and the id tiebreak decides between them. Millisecond
chronological ordering is preserved; sub-millisecond ordering is not promised.
Date-filter bounds are normalized through the same expression, so a range
comparison never mixes precisions.

**Sort keys must be NOT NULL and immutable.** Both requirements are structural,
not stylistic:

* ``NULL`` -- ``NORMALIZED_INSTANT`` returns NULL for an unreadable value, and
  ``WHERE normalized < ?`` is then NULL, i.e. false. Under ``DESC`` SQLite sorts
  NULLs last, so such a row would be visible on page 1 only if page 1 reached the
  end, and would be *permanently unreachable* on every later page. Migration 042
  keeps unreadable values out; :func:`assert_sortable` is the runtime backstop.
* **Mutable** -- a sort key that moves lets a row cross the cursor boundary and be
  served twice or skipped. This is why ``runs.started_at`` is not a sort key
  (nullable for legacy PENDING Runs) and why ``last_activity_at`` cannot be one at
  all (derived from child rows, so it moves whenever they are written).

Consistency model
-----------------
Ordering is stable across pages because sort keys are immutable. **Filter
membership is not**: lifecycle ``state`` and completion-range filters read
columns that legitimately change, so a row can enter or leave a filtered set
mid-traversal. A traversal is not a database snapshot unless an endpoint pins an
``as_of``. That is a documented property, not a defect -- pinning everything
would require a repeatable-read snapshot per traversal.

Filters
-------
All filters combine with **AND**. Unknown keys are refused rather than ignored,
because a silently dropped filter returns more rows than the caller asked for --
the failure mode that matters when the filter was the security-relevant one.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from datetime import UTC, datetime
from typing import Any, Final, Mapping

from voscus.db.cursor import MAX_CURSOR_TOKEN_BYTES, fingerprint
from voscus.domain_model.common import DomainModelError, parse_timestamp
from voscus.engine.decision_engine import RISK_THRESHOLD_HIGH, RISK_THRESHOLD_MEDIUM

__all__ = [
    "DEFAULT_PAGE_SIZE",
    "MAX_PAGE_SIZE",
    "NORMALIZED_INSTANT",
    "RISK_BANDS",
    "RISK_BAND_EXPR",
    "ActionQuery",
    "DateRange",
    "InvalidPageSizeError",
    "MalformedCursorError",
    "OrderSpec",
    "ProjectQuery",
    "QueryValidationError",
    "RunQuery",
    "SessionQuery",
    "UnsupportedFilterError",
    "assert_sortable",
    "normalize_instant",
]

# THE normalization. Referenced by every ORDER BY, every keyset predicate, every
# date bound, and -- verbatim -- by migration 042's expression indexes. A test
# asserts the migration text contains this exact formatting, because SQLite
# matches expression indexes structurally and a divergence would silently drop
# every query to a full scan.
NORMALIZED_INSTANT: Final[str] = "strftime('%Y-%m-%d %H:%M:%f', {column})"

# THE risk-band expression, for the same reason.
#
# Written as a NESTED CASE rather than `json_valid(...) AND json_type(...)`:
# SQLite does not guarantee AND evaluation order, so a flat conjunction could
# evaluate `json_type` on malformed JSON first and abort the whole query with
# "malformed JSON" -- one bad row taking out every result. CASE *is* documented
# as lazy, so the guard is structural.
#
# Yields NULL, never an error, for: malformed JSON, a non-object document, an
# absent key, a JSON boolean (`json_type` reports 'true', so the IN excludes it
# before it can coerce to 1), a non-finite value, and anything outside [0, 1].
# NULL matches no band predicate, so every invalid form is excluded without a
# special case anywhere else.
RISK_BAND_EXPR: Final[str] = (
    "CASE WHEN json_valid({column}) THEN CASE "
    "WHEN json_type({column}, '$.overall_risk') IN ('real', 'integer') "
    "AND json_extract({column}, '$.overall_risk') BETWEEN 0.0 AND 1.0 "
    "THEN json_extract({column}, '$.overall_risk') END END"
)

# Bands as (exclusive lower bound, inclusive upper bound), derived from the SAME
# thresholds the engine uses, imported rather than retyped. Mirrors
# voscus.domain_model.decision.risk_level_for_score exactly:
#   score >  HIGH   -> high
#   score >  MEDIUM -> medium
#   otherwise       -> low
RISK_BANDS: Final[Mapping[str, tuple[float | None, float | None]]] = {
    "low": (None, RISK_THRESHOLD_MEDIUM),
    "medium": (RISK_THRESHOLD_MEDIUM, RISK_THRESHOLD_HIGH),
    "high": (RISK_THRESHOLD_HIGH, None),
}

DEFAULT_PAGE_SIZE: Final[int] = 50
MAX_PAGE_SIZE: Final[int] = 200

# Filters a caller may name but that this read model refuses to answer. Named
# explicitly so the refusal is a deterministic, documented error rather than an
# "unknown filter" that reads like a typo -- and so it can never be silently
# accepted-then-ignored, which would understate what the caller asked for.
_REFUSED_FILTERS: Final[Mapping[str, str]] = {
    "activity_from": "last_activity_at is derived and cannot be filtered",
    "activity_to": "last_activity_at is derived and cannot be filtered",
    "order_by": "ordering is fixed per query and cannot be chosen by the caller",
    "sort": "ordering is fixed per query and cannot be chosen by the caller",
}


class QueryValidationError(ValueError):
    """A list query is malformed: unknown filter, bad enum, range, or page size."""


class InvalidPageSizeError(QueryValidationError):
    """The requested page size is not a supported integer."""


class MalformedCursorError(QueryValidationError):
    """The opaque cursor token cannot be accepted for decoding."""


class UnsupportedFilterError(QueryValidationError):
    """A named filter is understood but deliberately not offered.

    Distinct from "unknown" so the caller learns the difference between a typo
    and a capability this read model does not have.
    """


def normalize_instant(value: datetime) -> str:
    """Render an instant in the SAME form :data:`NORMALIZED_INSTANT` produces.

    Converted to UTC first -- the SQL expression resolves offsets, so a bound
    that merely relabelled its offset would compare against a different moment.
    Truncated to milliseconds for the same reason: stored values are compared at
    that resolution, so a bound carrying microseconds would apply a precision the
    column side cannot express.
    """
    aware = value.astimezone(UTC)
    return f"{aware.strftime('%Y-%m-%d %H:%M:%S')}.{aware.microsecond // 1000:03d}"


def assert_sortable(rows, *, column: str) -> None:
    """Fail closed if a page contains an unreadable sort value.

    Defence in depth only. The primary control is migration 042: a preflight for
    rows that already exist and a ``BEFORE INSERT`` guard for new ones. This
    cannot see a row the cursor predicate already excluded -- which is exactly
    why it is not the primary control -- but it does catch a guard that was
    dropped by a later migration before the omission becomes silent data loss.
    """
    for row in rows:
        if row[column] is None:
            raise QueryValidationError(
                f"a row has an unreadable {column}; ordering cannot be trusted"
            )


@dataclass(frozen=True, slots=True)
class DateRange:
    """An inclusive ``[start, end]`` bound on one normalized column."""

    start: datetime | None = None
    end: datetime | None = None

    def __post_init__(self) -> None:
        if self.start is not None and self.end is not None and self.start > self.end:
            raise QueryValidationError("range start must not be after range end")

    @property
    def is_empty(self) -> bool:
        return self.start is None and self.end is None

    def clauses(self, expression: str) -> tuple[list[str], list[Any]]:
        """Predicates and parameters bounding ``expression``.

        ``expression`` is already the normalized form, so both sides of every
        comparison went through the same resolution.
        """
        clauses: list[str] = []
        params: list[Any] = []
        if self.start is not None:
            clauses.append(f"{expression} >= ?")
            params.append(normalize_instant(self.start))
        if self.end is not None:
            clauses.append(f"{expression} <= ?")
            params.append(normalize_instant(self.end))
        return clauses, params

    def as_fingerprint(self) -> list[str | None]:
        return [
            normalize_instant(self.start) if self.start else None,
            normalize_instant(self.end) if self.end else None,
        ]


@dataclass(frozen=True, slots=True)
class OrderSpec:
    """The total order of one list query.

    ``sort_column`` must be NOT NULL and immutable (see the module docstring);
    ``tiebreak_column`` must be unique within the driving table, or the order is
    not total and pages can repeat or skip rows.

    ``descending`` is per query, never global: the two Project routes are ASC
    today, and an endpoint must not silently flip its order when a caller
    switches from ``offset`` to ``cursor``.
    """

    sort_column: str
    tiebreak_column: str
    descending: bool = True

    @property
    def normalized_sort(self) -> str:
        return NORMALIZED_INSTANT.format(column=self.sort_column)

    @property
    def direction(self) -> str:
        return "DESC" if self.descending else "ASC"

    def order_by(self) -> str:
        return (
            f"ORDER BY {self.normalized_sort} {self.direction}, "
            f"{self.tiebreak_column} {self.direction}"
        )

    def keyset_clause(self, cursor) -> tuple[str, list[Any]]:
        """The "strictly after this boundary" predicate, and its parameters.

        A row-value comparison expressed longhand, so the tie case is explicit:
        strictly past the instant, **or** on the same instant with an id strictly
        past the boundary id. Together with a unique tiebreak this visits every
        row exactly once.
        """
        operator = "<" if self.descending else ">"
        normalized = self.normalized_sort
        clause = (
            f"({normalized} {operator} ? OR ({normalized} = ? "
            f"AND {self.tiebreak_column} {operator} ?))"
        )
        return clause, [cursor.sort_value, cursor.sort_value, cursor.tiebreak_id]


def _coerce_limit(raw: Any) -> int:
    if raw is None:
        return DEFAULT_PAGE_SIZE
    if isinstance(raw, bool) or not isinstance(raw, (int, str)):
        raise InvalidPageSizeError("limit must be an integer")
    try:
        limit = int(raw)
    except (TypeError, ValueError) as exc:
        raise InvalidPageSizeError("limit must be an integer") from exc
    if not 1 <= limit <= MAX_PAGE_SIZE:
        raise InvalidPageSizeError(f"limit must be between 1 and {MAX_PAGE_SIZE}")
    return limit


def _coerce_instant(raw: Any, *, name: str) -> datetime | None:
    if raw is None:
        return None
    try:
        return parse_timestamp(raw, name=name, allow_none=True)
    except (DomainModelError, TypeError, ValueError) as exc:
        # Narrow deliberately: parse_timestamp raises DomainModelError for a
        # malformed value and TypeError for a wrong type. Catching everything
        # would turn a genuine bug in here into a 400 blamed on the caller.
        raise QueryValidationError(f"{name} must be an ISO 8601 timestamp") from exc


def _coerce_enum(raw: Any, *, name: str, allowed) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or raw not in allowed:
        raise QueryValidationError(
            f"{name} must be one of {', '.join(sorted(allowed))}"
        )
    return raw


def _coerce_identifier(raw: Any, *, name: str) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.strip():
        raise QueryValidationError(f"{name} must be a non-empty string")
    if len(raw) > 256:
        raise QueryValidationError(f"{name} is too long")
    return raw


def _coerce_cursor(raw: Any) -> str | None:
    """Carry the token opaquely; do NOT validate it as an identifier.

    A cursor is not a domain identifier and is bounded by
    :data:`voscus.db.cursor.MAX_CURSOR_TOKEN_BYTES`, which is larger than the
    identifier cap. Running it through the identifier coercion rejected every
    real token as "too long" -- and reported it as a malformed *filter*, which
    is not what went wrong. Its structure, version and signature are the cursor
    module's business; this only bounds it before that work begins.
    """
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.strip():
        raise MalformedCursorError("cursor must be a non-empty string")
    if len(raw.encode("utf-8", errors="ignore")) > MAX_CURSOR_TOKEN_BYTES:
        raise MalformedCursorError("cursor is invalid")
    return raw


def _reject_unknown(params: Mapping[str, Any], *, allowed: frozenset[str]) -> None:
    """Refuse anything not in the entity's filter matrix, deterministically."""
    for key in params:
        if key in _REFUSED_FILTERS:
            raise UnsupportedFilterError(f"{key} is not supported: {_REFUSED_FILTERS[key]}")
    unknown = sorted(set(params) - allowed)
    if unknown:
        raise QueryValidationError(f"unknown filter(s): {', '.join(unknown)}")


@dataclass(frozen=True, slots=True)
class _BaseQuery:
    """Shared page controls. Subclasses add the entity's own filters."""

    limit: int = DEFAULT_PAGE_SIZE
    cursor: str | None = None

    def filter_fingerprint(self) -> str:
        """Digest of the *predicate-bearing* filters only.

        ``limit`` and ``cursor`` are excluded deliberately. Page size changes how
        much of an ordered sequence is returned, never which records are in it,
        so binding it would forbid a client changing page size mid-traversal for
        no safety gain. The cursor is the thing being validated and obviously
        cannot bind itself.

        Values are normalized before hashing, so ``status=active`` supplied
        explicitly and the same value arrived at by defaulting produce one
        fingerprint -- otherwise a first page and its continuation could disagree
        about a filter neither caller changed.
        """
        payload = {
            entry.name: getattr(self, entry.name)
            for entry in fields(self)
            if entry.name not in ("limit", "cursor")
        }
        for key, value in list(payload.items()):
            if isinstance(value, DateRange):
                payload[key] = value.as_fingerprint()
            elif isinstance(value, datetime):
                payload[key] = normalize_instant(value)
        return fingerprint(payload)


@dataclass(frozen=True, slots=True)
class ProjectQuery(_BaseQuery):
    """Operator-facing Project listing filters."""

    KIND = "projects_for_operator"
    ALLOWED = frozenset({"status", "created_from", "created_to", "limit", "cursor"})

    status: str | None = None
    created: DateRange = field(default_factory=DateRange)

    @classmethod
    def from_params(cls, params: Mapping[str, Any]) -> "ProjectQuery":
        _reject_unknown(params, allowed=cls.ALLOWED)
        return cls(
            limit=_coerce_limit(params.get("limit")),
            cursor=_coerce_cursor(params.get("cursor")),
            status=_coerce_enum(
                params.get("status"), name="status", allowed={"active", "archived"},
            ),
            created=DateRange(
                _coerce_instant(params.get("created_from"), name="created_from"),
                _coerce_instant(params.get("created_to"), name="created_to"),
            ),
        )


@dataclass(frozen=True, slots=True)
class SessionQuery(_BaseQuery):
    """Session listing filters.

    ``agent_id`` narrows an **operator** read to one agent. It is not how an
    agent scopes its own read: an agent's ownership comes from its authenticated
    identity, passed separately to the query method, and a service refuses a
    caller-supplied ``agent_id`` that disagrees with it.
    """

    KIND = "sessions"
    ALLOWED = frozenset({
        "agent_id", "status", "started_from", "started_to",
        "ended_from", "ended_to", "limit", "cursor",
    })

    agent_id: str | None = None
    status: str | None = None
    started: DateRange = field(default_factory=DateRange)
    ended: DateRange = field(default_factory=DateRange)

    @classmethod
    def from_params(cls, params: Mapping[str, Any]) -> "SessionQuery":
        _reject_unknown(params, allowed=cls.ALLOWED)
        return cls(
            limit=_coerce_limit(params.get("limit")),
            cursor=_coerce_cursor(params.get("cursor")),
            agent_id=_coerce_identifier(params.get("agent_id"), name="agent_id"),
            status=_coerce_enum(
                params.get("status"), name="status",
                allowed={"pending", "active", "completed", "failed",
                         "cancelled", "expired"},
            ),
            started=DateRange(
                _coerce_instant(params.get("started_from"), name="started_from"),
                _coerce_instant(params.get("started_to"), name="started_to"),
            ),
            ended=DateRange(
                _coerce_instant(params.get("ended_from"), name="ended_from"),
                _coerce_instant(params.get("ended_to"), name="ended_to"),
            ),
        )


@dataclass(frozen=True, slots=True)
class RunQuery(_BaseQuery):
    """Run listing filters. ``session_id`` narrows to one Session."""

    KIND = "runs"
    ALLOWED = frozenset({
        "session_id", "agent_id", "status", "created_from", "created_to",
        "started_from", "started_to", "completed_from", "completed_to",
        "limit", "cursor",
    })

    session_id: str | None = None
    agent_id: str | None = None
    status: str | None = None
    created: DateRange = field(default_factory=DateRange)
    started: DateRange = field(default_factory=DateRange)
    completed: DateRange = field(default_factory=DateRange)

    @classmethod
    def from_params(cls, params: Mapping[str, Any]) -> "RunQuery":
        _reject_unknown(params, allowed=cls.ALLOWED)
        return cls(
            limit=_coerce_limit(params.get("limit")),
            cursor=_coerce_cursor(params.get("cursor")),
            session_id=_coerce_identifier(params.get("session_id"), name="session_id"),
            agent_id=_coerce_identifier(params.get("agent_id"), name="agent_id"),
            status=_coerce_enum(
                params.get("status"), name="status",
                allowed={"pending", "running", "succeeded", "failed",
                         "cancelled", "timed_out"},
            ),
            created=DateRange(
                _coerce_instant(params.get("created_from"), name="created_from"),
                _coerce_instant(params.get("created_to"), name="created_to"),
            ),
            started=DateRange(
                _coerce_instant(params.get("started_from"), name="started_from"),
                _coerce_instant(params.get("started_to"), name="started_to"),
            ),
            completed=DateRange(
                _coerce_instant(params.get("completed_from"), name="completed_from"),
                _coerce_instant(params.get("completed_to"), name="completed_to"),
            ),
        )


@dataclass(frozen=True, slots=True)
class ActionQuery(_BaseQuery):
    """Action listing filters, including Decision outcome and risk band.

    ``decision`` and ``risk_level`` are properties of an Action's **Decisions**,
    of which it may have several (every re-evaluation appends one). They are
    applied with EXISTS semantics -- include the Action when at least one of its
    Decisions matches -- never as a join, which would duplicate the driving row
    and destroy the tiebreak's uniqueness.
    """

    KIND = "actions"
    ALLOWED = frozenset({
        "session_id", "run_id", "agent_id", "action_type", "decision",
        "risk_level", "created_from", "created_to", "limit", "cursor",
    })

    session_id: str | None = None
    run_id: str | None = None
    agent_id: str | None = None
    action_type: str | None = None
    decision: str | None = None
    risk_level: str | None = None
    created: DateRange = field(default_factory=DateRange)

    @classmethod
    def from_params(cls, params: Mapping[str, Any]) -> "ActionQuery":
        _reject_unknown(params, allowed=cls.ALLOWED)
        return cls(
            limit=_coerce_limit(params.get("limit")),
            cursor=_coerce_cursor(params.get("cursor")),
            session_id=_coerce_identifier(params.get("session_id"), name="session_id"),
            run_id=_coerce_identifier(params.get("run_id"), name="run_id"),
            agent_id=_coerce_identifier(params.get("agent_id"), name="agent_id"),
            action_type=_coerce_identifier(
                params.get("action_type"), name="action_type",
            ),
            decision=_coerce_enum(
                params.get("decision"), name="decision",
                allowed={"ALLOW", "ESCALATE", "DENY"},
            ),
            risk_level=_coerce_enum(
                params.get("risk_level"), name="risk_level", allowed=set(RISK_BANDS),
            ),
            created=DateRange(
                _coerce_instant(params.get("created_from"), name="created_from"),
                _coerce_instant(params.get("created_to"), name="created_to"),
            ),
        )

    def decision_exists_clause(self, *, risk_column: str) -> tuple[str, list[Any]]:
        """EXISTS predicate over this Action's Decisions, or ``("", [])``.

        One subquery covers both filters, so an Action qualifies only when a
        **single** Decision satisfies every Decision-level condition -- rather
        than one Decision matching the outcome while a different one matches the
        band, which is not what a caller combining them means.
        """
        inner: list[str] = []
        params: list[Any] = []
        if self.decision is not None:
            inner.append("d2.decision = ?")
            params.append(self.decision)
        if self.risk_level is not None:
            lower, upper = RISK_BANDS[self.risk_level]
            band = RISK_BAND_EXPR.format(column=risk_column)
            inner.append(f"{band} IS NOT NULL")
            if lower is not None:
                inner.append(f"{band} > ?")
                params.append(lower)
            if upper is not None:
                inner.append(f"{band} <= ?")
                params.append(upper)
        if not inner:
            return "", []
        return (
            "EXISTS (SELECT 1 FROM decisions AS d2 WHERE d2.action_id = a.action_id"
            f" AND {' AND '.join(inner)})",
            params,
        )
