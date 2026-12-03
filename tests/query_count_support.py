"""Counting the SQL a read path actually issues.

Chunk C's N+1 guarantee is *bounded query count independent of result count*.
That is only meaningful if it is measured, so this module provides the seam:
``sqlite3``'s ``set_trace_callback``, which fires once per statement the
connection executes.

Two deliberate choices, both of which a naive counter gets wrong:

**Transaction bookkeeping is excluded.** ``unit_of_work`` / ``owned_transaction``
/ ``immediate_transaction`` emit ``BEGIN``, ``BEGIN IMMEDIATE``, ``COMMIT`` and
``ROLLBACK``, and ``connect_db`` issues ``PRAGMA``s. Counting those would pin
transaction *structure* into a test about *fan-out*, so a legitimate change to
where a boundary sits would fail an N+1 test for no reason. They are filtered.

**Assert invariance, not an exact number.** ``assert count == 4`` is a churn
magnet: it fails on every harmless refactor while still passing if the query
count grows linearly for a *different* reason. What actually encodes the
guarantee is that the count for one row equals the count for many --
:func:`assert_query_count_is_independent_of_page_size` is the assertion these
tests should reach for, and it fails loudly when a per-row query reappears.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from typing import Callable, Iterator, TypeVar

__all__ = [
    "QueryLog",
    "assert_query_count_is_independent_of_page_size",
    "count_queries",
    "trace_queries",
]

_T = TypeVar("_T")

# Statement prefixes that describe transaction/connection bookkeeping rather
# than work done on behalf of the caller.
_BOOKKEEPING = ("BEGIN", "COMMIT", "ROLLBACK", "END", "SAVEPOINT", "RELEASE", "PRAGMA")


class QueryLog(list):
    """Every non-bookkeeping statement executed inside a :func:`trace_queries`."""

    def of_kind(self, keyword: str) -> list[str]:
        """Statements whose first word matches ``keyword`` (case-insensitive)."""
        wanted = keyword.strip().upper()
        return [sql for sql in self if sql.lstrip().upper().startswith(wanted)]

    def summary(self) -> str:
        """A readable dump, for assertion messages."""
        return "\n".join(
            f"  {index + 1:>3}. {' '.join(sql.split())[:110]}"
            for index, sql in enumerate(self)
        )


@contextmanager
def trace_queries(conn: sqlite3.Connection) -> Iterator[QueryLog]:
    """Record the statements ``conn`` executes inside this block.

    Restores any previously installed trace callback is NOT attempted: sqlite3
    exposes no getter for it, so nesting two of these would silently lose the
    outer one. Nesting is therefore not supported, and the callback is cleared
    on exit.
    """
    log = QueryLog()

    def _record(statement: str) -> None:
        first = statement.lstrip().split(None, 1)
        if first and first[0].upper() in _BOOKKEEPING:
            return
        log.append(statement)

    conn.set_trace_callback(_record)
    try:
        yield log
    finally:
        conn.set_trace_callback(None)


def count_queries(conn: sqlite3.Connection, call: Callable[[], _T]) -> tuple[_T, QueryLog]:
    """Run ``call``, returning ``(result, log)``."""
    with trace_queries(conn) as log:
        result = call()
    return result, log


def assert_query_count_is_independent_of_page_size(
    conn: sqlite3.Connection,
    *,
    small: Callable[[], object],
    large: Callable[[], object],
    label: str,
) -> QueryLog:
    """The N+1 assertion: one row and many rows must cost the same statements.

    ``small`` and ``large`` must perform the *same* read over a one-item and a
    many-item result. Returns the large log so a caller can assert further
    (for example that the page query itself appears exactly once).
    """
    _small_result, small_log = count_queries(conn, small)
    _large_result, large_log = count_queries(conn, large)
    if len(small_log) != len(large_log):
        raise AssertionError(
            f"{label}: query count grew with result size "
            f"({len(small_log)} -> {len(large_log)}), which is an N+1.\n"
            f"one-item statements:\n{small_log.summary()}\n"
            f"many-item statements:\n{large_log.summary()}"
        )
    return large_log
