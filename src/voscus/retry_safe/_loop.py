"""The bounded busy-retry loop (audit P1-21, checklist Gate 2.6).

``busy_timeout`` absorbs most contention inside SQLite. This adds a bounded,
jittered application-level retry on top, for the case where that timeout itself
elapses under sustained pressure from a second process.

Three structural properties, not conventions
============================================

**There is no callback.** The loop is operation-specific and calls one canonical
named function. A generic ``run(operation: Callable[[], T])`` would make the
retried work unanalysable — an arbitrary callable can hide anything — which is
exactly what the previous design could not rule out.

**The loop owns the transaction.** ``try/except/else`` is load-bearing. A busy
error raised *during* commit is inside the ``try`` and is retried, because
nothing committed. Once ``owned_transaction.__exit__`` returns cleanly, control
moves to ``else:`` and the retry-catching region is over — so a **confirmed
commit can never be replayed**. The attempt itself performs no transaction
management, which is enforced statically.

**Retry refuses to run inside a transaction it does not own.** Under an enclosing
owned scope for the same connection, ``owned_transaction`` degrades to a bare
``yield``: nothing would roll back between attempts. That is refused up front.

``scripts/retry_call_graph.py`` proves mechanically that nothing reachable from
this module — the loop's own helpers included, since they run on every retry —
can reach an external side effect.
"""

from __future__ import annotations

import random
import sqlite3
import time

from voscus.db.txn import owned_transaction, transaction_is_owned
from voscus.retry_safe.claims import _approval_claim_attempt
from voscus.retry_safe.errors import RetryScopeError, SqliteBusyError
from voscus.retry_safe.models import ApprovalClaim, ApprovalClaimRequest, RetryPolicy

__all__ = ["claim_execution_with_approval"]

# SQLite reports contention as OperationalError; the message is the only
# discriminator the driver exposes. This is the ONE place these markers may
# appear, and the one place `except sqlite3.OperationalError` may appear —
# both enforced by the call-graph verifier, so a hand-written retry loop
# elsewhere cannot escape review.
_BUSY_MARKERS = ("database is locked", "database table is locked")


def _is_busy_error(exc: BaseException) -> bool:
    """Whether ``exc`` is SQLite reporting lock contention.

    ``SqliteBusyError`` is excluded explicitly. It subclasses
    ``OperationalError``, so an exhausted inner budget would otherwise be
    eligible for re-retrying by an outer loop; today that is prevented only by
    its message wording, which is correctness by accident.
    """
    if isinstance(exc, SqliteBusyError):
        return False
    if not isinstance(exc, sqlite3.OperationalError):
        return False
    message = str(exc).lower()
    return any(marker in message for marker in _BUSY_MARKERS)


def _backoff_delay_seconds(attempt: int, policy: RetryPolicy) -> float:
    """Exponential backoff with full jitter.

    Two contending processes that backed off identically would collide again on
    every attempt, so the delay is uniform over ``[0, base * 2**attempt)``.
    """
    return policy.base_delay_ms * (2**attempt) * random.random() / 1000.0


def _sleep(seconds: float) -> None:
    """The one audited sleep in the retry path.

    Isolated in its own function so the verifier can treat it as the single
    permitted route to ``time.sleep`` and reject every other one, and so a test
    can count attempts by patching this private symbol without touching the
    operation under test.
    """
    time.sleep(seconds)


def _require_retryable_scope(conn: sqlite3.Connection) -> None:
    """The connection must be exactly a connection, and unowned."""
    if type(conn) is not sqlite3.Connection:  # pylint: disable=unidiomatic-typecheck
        raise TypeError(
            "retry-safe operations require an exact sqlite3.Connection, "
            f"got {type(conn).__name__}"
        )
    if transaction_is_owned(conn):
        raise RetryScopeError(
            "retry cannot run inside a transaction it does not own: nothing "
            "would roll back between attempts"
        )


def claim_execution_with_approval(
    conn: sqlite3.Connection,
    request: ApprovalClaimRequest,
    policy: RetryPolicy,
) -> ApprovalClaim:
    """Atomically claim an execution and spend its approval, with bounded retry.

    Retries only on lock contention. Every other exception — including a
    non-busy ``OperationalError`` — propagates unchanged on the first attempt, so
    a genuine schema or constraint failure is never mistaken for contention.
    Raises :class:`SqliteBusyError` when the budget is exhausted, chained to the
    last underlying busy error.
    """
    _require_retryable_scope(conn)
    if type(request) is not ApprovalClaimRequest:  # pylint: disable=unidiomatic-typecheck
        raise TypeError(
            "claim_execution_with_approval requires an exact ApprovalClaimRequest"
        )
    if type(policy) is not RetryPolicy:  # pylint: disable=unidiomatic-typecheck
        raise TypeError("claim_execution_with_approval requires an exact RetryPolicy")

    last: sqlite3.OperationalError | None = None
    for attempt in range(policy.max_retries + 1):
        try:
            with owned_transaction(conn):
                result = _approval_claim_attempt(conn, request)
        except sqlite3.OperationalError as exc:
            if not _is_busy_error(exc):
                raise
            last = exc
            if attempt == policy.max_retries:
                break
            _sleep(_backoff_delay_seconds(attempt, policy))
        else:
            # The transaction committed. Anything that fails from here on is
            # outside the retry-catching region by construction.
            return result
    raise SqliteBusyError(
        f"database remained locked after {policy.max_retries + 1} attempt(s)"
    ) from last
