"""Typed failures raised by the retry-safe boundary.

These live in their own module, outside ``__init__.__all__`` (which is
deliberately callable-only so that no value type can be mistaken for a retry
root). ``voscus.retry_safe.errors`` is the supported import path for callers and
tests.
"""

from __future__ import annotations

import sqlite3

__all__ = [
    "ExecutionReplayConflictError",
    "RetryScopeError",
    "RetrySafeError",
    "SqliteBusyError",
]


class RetrySafeError(RuntimeError):
    """Base class for refusals raised at the retry-safe boundary."""


class RetryScopeError(RetrySafeError):
    """Retry was entered from inside a transaction it does not own.

    Retrying is only sound when each attempt owns and can roll back its own
    transaction. Inside an enclosing owned scope for the same connection,
    ``owned_transaction`` degrades to a bare ``yield``, so nothing would roll
    back between attempts and a retry would replay writes on top of a still-open
    outer transaction.
    """


class ExecutionReplayConflictError(RetrySafeError):
    """A replayed execution claim is no longer in an authorizable state."""


class SqliteBusyError(sqlite3.OperationalError):
    """A contended write did not succeed within the bounded retry budget.

    Subclasses ``sqlite3.OperationalError`` so callers that already handle
    database failures keep working, while remaining distinguishable from a
    first-attempt failure. The busy predicate explicitly excludes this type, so
    an exhausted inner budget can never be mistaken for fresh contention by an
    outer one.
    """
