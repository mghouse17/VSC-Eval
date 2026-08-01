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
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator

__all__ = ["owned_transaction", "unit_of_work", "transaction_is_owned"]

_OWNED: ContextVar[bool] = ContextVar("voscus_transaction_owned", default=False)


def transaction_is_owned() -> bool:
    """Whether an enclosing scope has taken ownership of the transaction."""
    return _OWNED.get()


@contextmanager
def owned_transaction(conn: sqlite3.Connection) -> Iterator[None]:
    """Take ownership: nested :func:`unit_of_work` scopes stop committing.

    Everything inside commits together on clean exit, or rolls back together on
    any exception. Re-entrant: nesting one owned scope inside another is a
    no-op rather than an error, so a helper that needs atomicity can be called
    both standalone and from a larger transaction.
    """
    if _OWNED.get():
        yield
        return
    token = _OWNED.set(True)
    try:
        with conn:
            yield
    finally:
        _OWNED.reset(token)


@contextmanager
def unit_of_work(conn: sqlite3.Connection) -> Iterator[None]:
    """Commit this write, unless an outer scope owns the transaction.

    Drop-in for ``with conn:`` inside a service. On its own it behaves
    identically; inside an :func:`owned_transaction` it defers commit and
    rollback to the owner.
    """
    if _OWNED.get():
        yield
        return
    with conn:
        yield
