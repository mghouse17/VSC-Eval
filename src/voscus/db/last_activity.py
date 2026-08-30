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
"""

from __future__ import annotations

import sqlite3
from datetime import datetime

from voscus.domain_model.common import parse_timestamp

__all__ = ["run_last_activity_at", "session_last_activity_at"]


# Each entry contributes candidate instants for one scope column. Executions
# list their transition timestamps explicitly rather than "every _at column",
# so adding a column to the table is a deliberate decision here rather than a
# silent change of meaning -- which is how last_reconciliation_attempt_at stays
# out (see the module docstring).
_RUN_SOURCES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("runs", ("started_at", "completed_at", "updated_at")),
    ("actions", ("created_at",)),
    ("decisions", ("created_at",)),
    ("executions", (
        "created_at", "authorized_at", "started_at", "completed_at",
        "cancelled_at", "timed_out_at", "unknown_at",
    )),
)

_SESSION_SOURCES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("sessions", ("started_at", "ended_at")),
    ("runs", ("started_at", "completed_at", "updated_at")),
    ("actions", ("created_at",)),
    ("decisions", ("created_at",)),
    ("executions", (
        "created_at", "authorized_at", "started_at", "completed_at",
        "cancelled_at", "timed_out_at", "unknown_at",
    )),
)

# Approvals reach their Run only through their Decision: `escalations` carries a
# decision_id but no project_id/session_id/run_id of its own, so its activity is
# resolved by ancestry rather than by a linkage column it does not have.
_APPROVAL_SQL = """
    SELECT e.created_at, e.resolved_at
      FROM escalations AS e
      JOIN decisions   AS d ON d.decision_id = e.decision_id
     WHERE d.{scope} = ?
"""


def _candidates(
    conn: sqlite3.Connection, sources, *, scope: str, scope_id: str,
) -> list[str]:
    """Every stored timestamp string that counts as activity for this scope.

    One predicate serves every table: `runs.run_id` and `sessions.session_id`
    are those tables' own keys, and the same names are the linkage columns on
    everything below them, so `{scope} = ?` is correct in both directions.
    """
    values: list[str] = []
    for table, columns in sources:
        # `scope`, the table and the column names are module constants; the only
        # caller-supplied value is bound as a parameter.
        selected = ", ".join(columns)
        rows = conn.execute(
            f"SELECT {selected} FROM {table} WHERE {scope} = ?",  # nosec B608 - fixed names
            (scope_id,),
        ).fetchall()
        for row in rows:
            values.extend(value for value in tuple(row) if value is not None)
    approvals = conn.execute(
        _APPROVAL_SQL.format(scope=scope), (scope_id,),
    ).fetchall()
    for row in approvals:
        values.extend(value for value in tuple(row) if value is not None)
    return values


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

    Callers are responsible for authorization: this is invoked from inside the
    ownership-filtered service reads, so it never widens what a caller can see.
    """
    return _latest(_candidates(conn, _RUN_SOURCES, scope="run_id", scope_id=run_id))


def session_last_activity_at(
    conn: sqlite3.Connection, session_id: str,
) -> datetime | None:
    """Latest trusted activity instant for a Session, including all of its Runs.

    Child Runs and their governance records carry ``session_id`` directly, so
    this needs no per-Run fan-out and stays a fixed number of queries however
    many sibling Runs the Session has.
    """
    return _latest(
        _candidates(conn, _SESSION_SOURCES, scope="session_id", scope_id=session_id)
    )
