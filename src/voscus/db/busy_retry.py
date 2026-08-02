"""Bounded retry for contended SQLite writes (audit P1-21).

``busy_timeout`` handles most contention inside SQLite. This adds a bounded,
jittered application-level retry on top, for the case where the timeout itself
elapses under sustained pressure from a second process.

SCOPE — read this before using it
=================================

Retries are valid ONLY for a short, database-only, idempotent transaction.
A retryable callable must never:

* perform a filesystem, process, Git or HTTP side effect;
* hold a write lock across I/O of any kind;
* depend on having run exactly once.

A busy error encountered *around* a dispatch is not retried here. It surfaces to
the caller, which resolves it through the operation state machine — releasing
ownership before dispatch, or recording ``unknown`` at or after the execution
claim. Re-running a dispatch because the bookkeeping write was contended would
duplicate a real side effect, which is the failure mode this whole subsystem
exists to prevent.

**This is architectural separation plus testing, not an enforced guarantee.**
Python cannot inspect a callable for purity, and this module does not pretend
to. What holds the line is: the helper lives here, in a module that imports
nothing but ``sqlite3``; the constraint is stated in this docstring and at each
call site; and ``test_no_dispatch_path_is_wrapped_in_retry`` asserts that no
connector, gateway or executor module references it. A reviewer adding a call
from a dispatch path breaks that test.
"""

from __future__ import annotations

import random
import sqlite3
import time
from typing import Callable, TypeVar

__all__ = [
    "SqliteBusyError",
    "run_db_only_with_retry",
    "is_busy_error",
]

T = TypeVar("T")

# SQLite reports both as OperationalError; the message is the only discriminator
# the driver exposes.
_BUSY_MARKERS = ("database is locked", "database table is locked")


class SqliteBusyError(sqlite3.OperationalError):
    """A contended write did not succeed within the bounded retry budget."""


def is_busy_error(exc: BaseException) -> bool:
    """Whether ``exc`` is SQLite reporting lock contention."""
    if not isinstance(exc, sqlite3.OperationalError):
        return False
    message = str(exc).lower()
    return any(marker in message for marker in _BUSY_MARKERS)


def run_db_only_with_retry(
    operation: Callable[[], T],
    *,
    max_retries: int | None = None,
    base_delay_ms: int | None = None,
    sleep: Callable[[float], None] = time.sleep,
    jitter: Callable[[], float] = random.random,
) -> T:
    """Run a short, database-only, idempotent ``operation`` with bounded retry.

    Retries only on lock contention. Every other exception — including any
    non-busy ``OperationalError`` — propagates unchanged on the first attempt,
    so a genuine schema or constraint failure is never mistaken for contention.

    Raises :class:`SqliteBusyError` when the budget is exhausted, so an
    exhausted retry is distinguishable from a first-attempt failure.
    """
    from voscus.config import Config  # pylint: disable=import-outside-toplevel

    attempts = (
        int(getattr(Config, "VOSCUS_SQLITE_BUSY_MAX_RETRIES", 5))
        if max_retries is None
        else int(max_retries)
    )
    base_ms = (
        int(getattr(Config, "VOSCUS_SQLITE_BUSY_RETRY_BASE_MS", 25))
        if base_delay_ms is None
        else int(base_delay_ms)
    )
    if attempts < 0:
        raise ValueError("max_retries must not be negative")

    last: sqlite3.OperationalError | None = None
    for attempt in range(attempts + 1):
        try:
            return operation()
        except sqlite3.OperationalError as exc:
            if not is_busy_error(exc):
                raise
            last = exc
            if attempt == attempts:
                break
            # Exponential backoff with full jitter: two contending processes
            # that back off identically would collide again on every attempt.
            delay_ms = base_ms * (2**attempt) * jitter()
            sleep(delay_ms / 1000.0)
    raise SqliteBusyError(
        f"database remained locked after {attempts + 1} attempt(s)"
    ) from last
