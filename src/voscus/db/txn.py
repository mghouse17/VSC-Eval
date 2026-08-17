"""Composable transaction scopes.

``DatabaseService`` and ``ExecutionService`` each wrap their writes in
``with self._conn:``. That is correct in isolation and wrong the moment two of
them must commit together: ``sqlite3``'s connection context manager commits on
exit, so an inner ``with conn:`` **commits the outer scope's work too**, silently
turning one intended transaction into several. Audit Gate 1 item 3 requires the
approval consumption and the execution claim to be atomic, and the ``/decisions``
repair requires decision persistence and the terminal ledger transition to be
atomic, so that has to be fixable.

``conn.in_transaction`` cannot answer the question: entering ``with conn:`` does
not begin a transaction, so the first nested write would still see ``False`` and
commit. Ownership is therefore tracked explicitly in a ``ContextVar`` — per
thread and per task, so concurrent requests never see each other's scope.

Usage
-----
A service wraps each of its own writes in :func:`unit_of_work`. A caller that
needs several of those to commit together wraps them in
:func:`owned_transaction`; the inner scopes then become no-ops and the outer
scope alone commits, or rolls everything back.

A caller whose first act is a READ that decides a later write uses
:func:`immediate_transaction` instead, which takes the write lock up front so
two connections cannot both read the pre-write state and then collide on the
upgrade.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator

__all__ = [
    "immediate_transaction",
    "owned_transaction",
    "unit_of_work",
    "transaction_is_owned",
]

# Ownership is tracked PER CONNECTION, not as one flag.
#
# The first version of this module used a single boolean. That was wrong in a
# way that loses data rather than raising: with `owned_transaction(conn_a)` on
# the stack, a `unit_of_work(conn_b)` on a DIFFERENT connection saw "owned" and
# skipped its commit — so conn_b's write was silently dropped when its scope
# exited, and conn_a's commit never covered it because it is a different
# connection with a different transaction. Two connections are two
# transactions; only the connection that was actually claimed may defer.
#
# The set holds the connection objects themselves rather than id()s: a live
# reference is guaranteed for anything on the stack, so an id cannot be reused
# by a different connection mid-scope.
_OWNED: ContextVar[frozenset] = ContextVar(
    "voscus_owned_connections", default=frozenset()
)


def transaction_is_owned(conn: sqlite3.Connection) -> bool:
    """Whether an enclosing scope owns the transaction FOR THIS CONNECTION."""
    return conn in _OWNED.get()


@contextmanager
def owned_transaction(conn: sqlite3.Connection) -> Iterator[None]:
    """Take ownership of ``conn``: nested scopes on it stop committing.

    Everything inside commits together on clean exit, or rolls back together on
    any exception. Re-entrant per connection: nesting an owned scope for the
    same connection is a no-op, so a helper needing atomicity can be called both
    standalone and from a larger transaction. A scope for a DIFFERENT connection
    nests normally and commits on its own — it is a separate transaction.
    """
    if conn in _OWNED.get():
        yield
        return
    token = _OWNED.set(_OWNED.get() | {conn})
    try:
        with conn:
            yield
    finally:
        _OWNED.reset(token)


@contextmanager
def immediate_transaction(conn: sqlite3.Connection) -> Iterator[None]:
    """Own ``conn`` and take the write lock BEFORE the first read.

    ``owned_transaction`` opens a *deferred* transaction: the write lock is only
    acquired at the first write. A scope that reads a row, decides from it, and
    then writes is therefore racy across connections — both readers see the
    pre-write state and one loses the upgrade with ``database is locked``
    instead of the typed conflict the caller is trying to produce.
    ``BEGIN IMMEDIATE`` serializes such scopes, so exactly one proceeds and the
    other waits (``busy_timeout``) and then observes the committed decision.

    Composes with an existing owner for the same connection: nesting is a no-op,
    because the outer scope already holds whatever lock it took.
    """
    if transaction_is_owned(conn):
        yield
        return
    with owned_transaction(conn):
        conn.execute("BEGIN IMMEDIATE")
        yield


@contextmanager
def unit_of_work(conn: sqlite3.Connection) -> Iterator[None]:
    """Commit this write, unless an outer scope owns THIS connection.

    Drop-in for ``with conn:`` inside a service. On its own it behaves
    identically; inside an :func:`owned_transaction` for the same connection it
    defers commit and rollback to the owner.
    """
    if conn in _OWNED.get():
        yield
        return
    with conn:
        yield
