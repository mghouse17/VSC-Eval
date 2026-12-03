"""``last_activity_at`` — derived from trusted records, never reported by a caller.

**Derived, not stored.** There is no ``last_activity_at`` column anywhere. The
value is computed from timestamps the server itself wrote, so there is nothing to
backfill, nothing to keep in sync, and no cached copy that can disagree with the
records it summarizes. If a future list endpoint needs to sort by it at scale,
the upgrade is a cache declared non-authoritative and rebuildable from exactly
this query — not a second source of truth.

**Why it cannot be forged.** Every contributing value is a column written by
Voscus during a committed transaction. Caller metadata, the reserved
``voscus.*`` provenance keys, request timestamps and request bodies contribute
nothing, so an agent cannot advance its own activity by claiming to be busy. The
inverse also holds: work that left no durable row — a preview, a refused
transition, a rolled-back write, an exact idempotent replay — moves nothing,
because there is no row for ``MAX`` to see.

**Why the comparison is parsed, not lexical.** Stored timestamps are not one
shape. Managed writers emit ISO-8601 with ``+00:00``; rows created through a
SQLite ``DEFAULT CURRENT_TIMESTAMP`` carry ``'YYYY-MM-DD HH:MM:SS``'. Ordering
those as text is wrong in the direction that matters: ``' '`` (0x20) sorts before
``'T'`` (0x54), so a space-form 14:00 looks *earlier* than an ISO 13:00. Every
candidate is therefore parsed to an aware UTC instant and compared as an instant.
``SELECT MAX(...)`` in SQL would reintroduce exactly that bug.

**What deliberately does not count.** Reconciliation attempts and lease
heartbeats are *operational* activity, not governed work:
``ExecutionService._record_unresolved_reconciliation`` moves
``last_reconciliation_attempt_at`` on an UNKNOWN → UNKNOWN retry and appends an
event it documents as "not a matrix transition". Counting it would let a
background reconciler keep a Run looking perpetually active while no new
governance record exists — the opposite of "trusted records only". The
reconciliation evidence remains fully readable in its own right; it simply is not
*activity*.

**`created_at`, never `timestamp`.** The ``actions`` table carries both, and
they mean different things: ``timestamp`` is part of the Action the *agent*
submitted, while ``created_at`` is written by the database when the row is
recorded. Only the second is trusted evidence, so only the second is read here.
Using ``actions.timestamp`` would hand an agent direct control of its own
activity -- the precise forgery this contract exists to prevent.

**Precision is bounded by the coarsest contributing column, deliberately.**
``actions.created_at``, ``decisions.created_at`` and ``escalations.created_at``
are written by SQLite's ``DEFAULT CURRENT_TIMESTAMP``, which stores whole
seconds, while lifecycle timestamps carry microseconds. So a Decision recorded
in the same second a Run started may not advance the value. That is a resolution
limit, not a lost record, and it is preferred over the alternative: those columns
are consumed by lexical ``ORDER BY created_at`` in several queries
(``service.py``, ``action_relationships.py``, ``project_service.py``), so
switching their stored form to ISO would make new rows sort against old ones by
punctuation rather than by time. Normalizing on *output* (``format_utc``) gives
callers one canonical form without disturbing any stored ordering.

**Monotonic under supported writers.** No production code deletes from
``actions``, ``decisions``, ``escalations`` or ``executions``, and migration 041
makes the contributing timestamps immutable, so the maximum cannot move
backwards. This is a guarantee about shipped writers, not a structural one: the
tables are not delete-protected, and a direct ``DELETE`` (which only a test does)
could lower it. Absolute monotonicity would require deletion protection or
deriving from the audit chain; that trade is recorded rather than assumed.

**Derived per scope, but never per row.** :func:`last_activity_for` answers for
many entities in a fixed two statements, because a list endpoint that derived
this one row at a time would issue roughly six queries per item -- the N+1 this
module would otherwise create at exactly the moment it became useful. The
singular helpers are thin delegations to it, so there is one derivation rather
than two implementations and a test asserting they agree.

**Entity-scoped, never agent-scoped.** A Session's activity is the latest trusted
work *on that Session*, whoever performed it: the ``actions``, ``decisions`` and
``executions`` branches carry no agent predicate. That is deliberate and is what
lets the operator detail routes share this derivation, where filtering by an
agent would be actively wrong. The agent-scoped counts on ``GET /sessions`` ask a
different question -- what may this caller see -- and answer it separately
(docs/phase2-scope.md §7, "display ancestry" vs "visible membership").

**Absent and unreadable are different, and are kept apart in SQL.** A nullable
column that is simply NULL contributes no candidate. A non-null value SQLite
cannot interpret raises :class:`MalformedActivityTimestampError`. Collapsing the
two -- an ``ifnull(strftime(...), <floor>)``, say -- would silently downgrade a
corrupt timestamp into "no activity", which is the failure this whole module is
written to avoid. The singular path already raised here, and batching must not
be quietly more permissive than the code it replaces.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime
from typing import Sequence

from voscus.domain_model.common import DomainModelError, parse_timestamp

__all__ = [
    "MalformedActivityTimestampError",
    "last_activity_for",
    "run_last_activity_at",
    "session_last_activity_at",
]


class MalformedActivityTimestampError(DomainModelError):
    """A stored non-null activity timestamp is not a readable instant."""


# Each entry contributes candidate instants for one scope column. Executions
# list their transition timestamps explicitly rather than "every _at column",
# so adding a column to the table is a deliberate decision here rather than a
# silent change of meaning -- which is how last_reconciliation_attempt_at stays
# out (see the module docstring).
_EXECUTION_TIMESTAMPS: tuple[str, ...] = (
    "created_at", "authorized_at", "started_at", "completed_at",
    "cancelled_at", "timed_out_at", "unknown_at",
)

_RUN_SOURCES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("runs", ("started_at", "completed_at", "updated_at")),
    ("actions", ("created_at",)),
    ("decisions", ("created_at",)),
    ("executions", _EXECUTION_TIMESTAMPS),
)

_SESSION_SOURCES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("sessions", ("started_at", "ended_at")),
    ("runs", ("started_at", "completed_at", "updated_at")),
    ("actions", ("created_at",)),
    ("decisions", ("created_at",)),
    ("executions", _EXECUTION_TIMESTAMPS),
)

_SCOPES: dict[str, tuple[tuple[str, tuple[str, ...]], ...]] = {
    "run_id": _RUN_SOURCES,
    "session_id": _SESSION_SOURCES,
}

# The one normalization. Shared with voscus.db.listing so cursor ordering and
# activity comparison can never disagree about what a stored instant means.
_NORMALIZED = "strftime('%Y-%m-%d %H:%M:%f', c.ts)"


def _candidate_sql(scope: str, sources) -> str:
    """One UNION ALL relation of every NON-NULL candidate value, with its scope.

    Scope ids are bound ONCE into an ``ids`` CTE and joined against, rather than
    repeated as an ``IN`` list per branch. With five source tables and up to
    seven columns each that would be ~19 copies of the id list in one statement,
    which reaches SQLite's bound-parameter ceiling on a large page for no gain.

    ``IS NOT NULL`` is applied per branch, so an absent nullable column
    contributes no row at all. That is what lets a NULL normalization mean
    "unreadable" rather than "absent" -- the two are separated here, in SQL.
    """
    branches = [
        f"SELECT t.{scope} AS scope_id, t.{column} AS ts "  # nosec B608 - fixed names
        f"FROM {table} AS t JOIN ids ON t.{scope} = ids.scope_id "
        f"WHERE t.{column} IS NOT NULL"
        for table, columns in sources
        for column in columns
    ]
    # Approvals reach their Run only through their Decision: `escalations` carries
    # a decision_id but no project_id/session_id/run_id of its own, so its
    # activity is resolved by ancestry rather than by a linkage column it lacks.
    branches.extend(
        f"SELECT d.{scope} AS scope_id, e.{column} AS ts "  # nosec B608 - fixed names
        "FROM escalations AS e "
        "JOIN decisions AS d ON d.decision_id = e.decision_id "
        f"JOIN ids ON d.{scope} = ids.scope_id "
        f"WHERE e.{column} IS NOT NULL"
        for column in ("created_at", "resolved_at")
    )
    # Executions reach their scope through their ACTION as well as through their
    # own linkage columns, and for ordinary traffic that is the ONLY path that
    # works: `executions.session_id`/`run_id` are nullable, carry no hierarchy
    # trigger (docs/phase2-scope.md §5.4), and `POST /executions` passes only
    # `project_id` -- so a perfectly normal Execution under a Session has NULLs
    # in both, and the direct branches above see nothing. Without this, work the
    # Session-completion guard treats as open would never advance that Session's
    # activity: one Execution, two contradictory stories.
    #
    # An Execution reachable by BOTH paths contributes its instants twice. That
    # is free here -- this relation feeds a MAX, so a duplicate candidate cannot
    # change the answer. (`execution_count` is a different question, and
    # deduplicates with a UNION for exactly that reason.)
    branches.extend(
        f"SELECT a.{scope} AS scope_id, e.{column} AS ts "  # nosec B608 - fixed names
        "FROM executions AS e "
        "JOIN actions AS a ON a.action_id = e.action_id "
        f"JOIN ids ON a.{scope} = ids.scope_id "
        f"WHERE e.{column} IS NOT NULL"
        for column in _EXECUTION_TIMESTAMPS
    )
    return " UNION ALL ".join(branches)


def last_activity_for(
    conn: sqlite3.Connection, *, scope: str, scope_ids: Sequence[str],
) -> dict[str, datetime | None]:
    """Latest trusted activity instant for MANY scopes, in a fixed query count.

    ``scope`` is ``"run_id"`` or ``"session_id"``. Returns one entry per
    requested id; an id with no activity maps to ``None``, so a caller never has
    to distinguish "absent from the result" from "no activity".

    **Two statements, whatever the page size.** Neither grows a branch as
    ``scope_ids`` grows.

    **Why the maximum is finished in Python.** ``strftime('%f')`` resolves to
    milliseconds, while ``insert_run`` stamps ``started_at`` and ``updated_at``
    microseconds apart. Returning the SQL maximum directly would truncate a value
    the singular derivation reports exactly. So SQL narrows to the rows tied at
    the maximum *millisecond* -- normally one -- and Python takes the exact
    maximum of only those.

    Callers are responsible for authorization: this is invoked from inside the
    ownership-filtered service reads, so it never widens what a caller can see.
    """
    sources = _SCOPES.get(scope)
    if sources is None:
        raise ValueError(f"unsupported activity scope {scope!r}")
    unique_ids = list(dict.fromkeys(scope_ids))
    if not unique_ids:
        return {}

    ids_cte = "ids(scope_id) AS (VALUES " + ", ".join(["(?)"] * len(unique_ids)) + ")"
    candidates = _candidate_sql(scope, sources)

    # 1. Fail closed on any non-null value SQLite cannot read as an instant.
    #    Checked across the whole scoped corpus rather than only the rows that
    #    survive a later filter: a malformed value dropped silently here would
    #    understate activity with no signal anywhere.
    bad = conn.execute(
        f"""WITH {ids_cte}, c(scope_id, ts) AS ({candidates})
            SELECT c.scope_id AS scope_id, c.ts AS ts
              FROM c WHERE {_NORMALIZED} IS NULL LIMIT 1""",  # nosec B608 - fixed names
        unique_ids,
    ).fetchone()
    if bad is not None:
        raise MalformedActivityTimestampError(
            f"activity timestamp {bad['ts']!r} for {scope} {bad['scope_id']!r} "
            "is not a readable instant"
        )

    # 2. Raw values tied at each scope's maximum normalized instant.
    rows = conn.execute(
        f"""WITH {ids_cte}, c(scope_id, ts) AS ({candidates}),
            n(scope_id, ts, norm) AS (SELECT c.scope_id, c.ts, {_NORMALIZED} FROM c),
            m(scope_id, top) AS (
                SELECT n.scope_id, MAX(n.norm) FROM n GROUP BY n.scope_id
            )
            SELECT n.scope_id AS scope_id, n.ts AS ts
              FROM n JOIN m ON n.scope_id = m.scope_id
             WHERE n.norm = m.top""",  # nosec B608 - fixed names
        unique_ids,
    ).fetchall()

    grouped: dict[str, list[str]] = {scope_id: [] for scope_id in unique_ids}
    for row in rows:
        grouped[row["scope_id"]].append(row["ts"])
    return {scope_id: _latest(values) for scope_id, values in grouped.items()}


def _latest(values: list[str]) -> datetime | None:
    """Maximum of the values as *instants*, tolerating every stored shape."""
    instants = [
        parsed for parsed in (
            parse_timestamp(value, name="last_activity_at", allow_none=True)
            for value in values
        )
        if parsed is not None
    ]
    return max(instants) if instants else None


def run_last_activity_at(conn: sqlite3.Connection, run_id: str) -> datetime | None:
    """Latest trusted activity instant for one Run, or None if it has none.

    A thin delegation, deliberately: one derivation exists structurally rather
    than a singular and a batched implementation that can drift apart.
    """
    return last_activity_for(conn, scope="run_id", scope_ids=(run_id,))[run_id]


def session_last_activity_at(
    conn: sqlite3.Connection, session_id: str,
) -> datetime | None:
    """Latest trusted activity instant for a Session, including all of its Runs.

    Child Runs and their governance records carry ``session_id`` directly, so
    this needs no per-Run fan-out and stays a fixed number of queries however
    many sibling Runs the Session has.
    """
    return last_activity_for(
        conn, scope="session_id", scope_ids=(session_id,),
    )[session_id]
