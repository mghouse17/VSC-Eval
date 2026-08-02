"""Transaction ownership must be per connection (audit Gate 2 item 5).

The first version of ``voscus.db.txn`` tracked ownership in a single boolean
``ContextVar``. With ``owned_transaction(conn_a)`` on the stack, a
``unit_of_work(conn_b)`` on a *different* connection saw "owned" and skipped its
commit — so conn_b's write was silently dropped, and conn_a's commit never
covered it because it is a different connection with its own transaction.

That failure mode loses data without raising, which is why every test here
asserts on what is actually durable after the scope exits, read back through a
fresh connection rather than the one that wrote it.
"""

from __future__ import annotations

import sqlite3
import threading

import pytest

from voscus.db.store import connect_db
from voscus.db.txn import owned_transaction, transaction_is_owned, unit_of_work


def _table(conn: sqlite3.Connection, name: str = "t") -> None:
    conn.execute(f"CREATE TABLE IF NOT EXISTS {name} (v TEXT)")  # nosec B608
    conn.commit()


def _rows(path: str, name: str = "t") -> list[str]:
    """Read through a FRESH connection: only committed data is visible."""
    reader = connect_db(path)
    try:
        return [r[0] for r in reader.execute(f"SELECT v FROM {name}")]  # nosec B608
    finally:
        reader.close()


@pytest.fixture(name="db")
def _db(tmp_path):
    return str(tmp_path / "txn.db")


# ---------------------------------------------------------------------------
# The regression: two connections are two transactions
# ---------------------------------------------------------------------------


def test_second_connection_commits_inside_another_connections_owned_scope(tmp_path):
    """The exact bug: conn_b's write must survive, not be swallowed by conn_a.

    Two SEPARATE databases on purpose. SQLite permits one writer per database,
    so two write transactions on one file contend at the lock rather than at the
    ownership bookkeeping (see
    test_two_write_transactions_on_one_database_contend). Separate files remove
    the lock from the picture and leave exactly the thing under test: whether
    unit_of_work decides to commit based on THIS connection's ownership or on a
    global flag.
    """
    db_a = str(tmp_path / "a.db")
    db_b = str(tmp_path / "b.db")
    conn_a = connect_db(db_a)
    conn_b = connect_db(db_b)
    try:
        _table(conn_a)
        _table(conn_b)
        with owned_transaction(conn_a):
            conn_a.execute("INSERT INTO t (v) VALUES ('a')")
            # A DIFFERENT connection. Its unit_of_work must commit on its own.
            with unit_of_work(conn_b):
                conn_b.execute("INSERT INTO t (v) VALUES ('b')")
            # Committed already, before conn_a's scope has closed. Under the old
            # single-boolean ContextVar this read returned [] — the write was
            # deferred to an owner that could never commit it.
            assert _rows(db_b) == ["b"]
    finally:
        conn_a.close()
        conn_b.close()

    assert _rows(db_a) == ["a"]
    assert _rows(db_b) == ["b"]


def test_two_write_transactions_on_one_database_contend(db):
    """Documents why the test above uses two files.

    This is SQLite's own constraint, not something transaction ownership can
    change: a second writer on the same database waits for busy_timeout and then
    reports "database is locked". Worth pinning so nobody "fixes" the ownership
    code trying to make this case work.
    """
    conn_a = connect_db(db)
    conn_b = connect_db(db)
    try:
        _table(conn_a)
        with owned_transaction(conn_a):
            conn_a.execute("INSERT INTO t (v) VALUES ('a')")
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                with unit_of_work(conn_b):
                    conn_b.execute("INSERT INTO t (v) VALUES ('b')")
    finally:
        conn_a.close()
        conn_b.close()


def test_ownership_is_reported_per_connection(db):
    conn_a = connect_db(db)
    conn_b = connect_db(db)
    try:
        _table(conn_a)
        assert transaction_is_owned(conn_a) is False
        assert transaction_is_owned(conn_b) is False
        with owned_transaction(conn_a):
            assert transaction_is_owned(conn_a) is True
            assert transaction_is_owned(conn_b) is False, (
                "a different connection must never be reported as owned"
            )
        assert transaction_is_owned(conn_a) is False
    finally:
        conn_a.close()
        conn_b.close()


def test_rollback_of_one_connection_does_not_roll_back_the_other(tmp_path):
    """Independent transactions fail independently."""
    db_a = str(tmp_path / "ra.db")
    db_b = str(tmp_path / "rb.db")
    conn_a = connect_db(db_a)
    conn_b = connect_db(db_b)
    try:
        _table(conn_a)
        _table(conn_b)
        with pytest.raises(RuntimeError):
            with owned_transaction(conn_a):
                conn_a.execute("INSERT INTO t (v) VALUES ('a')")
                with unit_of_work(conn_b):
                    conn_b.execute("INSERT INTO t (v) VALUES ('b')")
                raise RuntimeError("conn_a fails after conn_b committed")
        # conn_a rolled back; conn_b's independent commit stands.
        assert _rows(db_a) == []
        assert _rows(db_b) == ["b"]
    finally:
        conn_a.close()
        conn_b.close()


# ---------------------------------------------------------------------------
# Same-connection semantics still hold
# ---------------------------------------------------------------------------


def test_nested_unit_of_work_defers_to_the_owner(db):
    conn = connect_db(db)
    try:
        _table(conn)
        with owned_transaction(conn):
            with unit_of_work(conn):
                conn.execute("INSERT INTO t (v) VALUES ('x')")
            # Deferred: not visible to another connection until the owner exits.
            assert _rows(db) == []
        assert _rows(db) == ["x"]
    finally:
        conn.close()


def test_owner_rolls_back_every_nested_write_on_the_same_connection(db):
    conn = connect_db(db)
    try:
        _table(conn)
        with pytest.raises(RuntimeError):
            with owned_transaction(conn):
                with unit_of_work(conn):
                    conn.execute("INSERT INTO t (v) VALUES ('x')")
                with unit_of_work(conn):
                    conn.execute("INSERT INTO t (v) VALUES ('y')")
                raise RuntimeError("boom")
        assert _rows(db) == []
    finally:
        conn.close()


def test_standalone_unit_of_work_commits(db):
    conn = connect_db(db)
    try:
        _table(conn)
        with unit_of_work(conn):
            conn.execute("INSERT INTO t (v) VALUES ('solo')")
        assert _rows(db) == ["solo"]
    finally:
        conn.close()


def test_owned_transaction_is_reentrant_for_the_same_connection(db):
    conn = connect_db(db)
    try:
        _table(conn)
        with owned_transaction(conn):
            with owned_transaction(conn):
                conn.execute("INSERT INTO t (v) VALUES ('n')")
            assert _rows(db) == [], "inner re-entry must not commit early"
        assert _rows(db) == ["n"]
    finally:
        conn.close()


def test_ownership_does_not_leak_between_threads(tmp_path):
    """ContextVar is per-thread; one thread's scope must not silence another's."""
    db_main = str(tmp_path / "m.db")
    db_worker = str(tmp_path / "w.db")
    conn_main = connect_db(db_main)
    _table(conn_main)
    # The worker's database must exist and be schema-ready BEFORE the worker
    # runs: creating it inside the thread would race the assertion below.
    _bootstrap = connect_db(db_worker)
    _table(_bootstrap)
    _bootstrap.close()
    seen: dict[str, bool] = {}
    started = threading.Event()
    release = threading.Event()

    def worker() -> None:
        conn_worker = connect_db(db_worker)
        try:
            started.wait(5)
            seen["owned_in_worker"] = transaction_is_owned(conn_worker)
            with unit_of_work(conn_worker):
                conn_worker.execute("INSERT INTO t (v) VALUES ('worker')")
        finally:
            conn_worker.close()
            release.set()

    thread = threading.Thread(target=worker)
    try:
        with owned_transaction(conn_main):
            conn_main.execute("INSERT INTO t (v) VALUES ('main')")
            thread.start()
            started.set()
            release.wait(10)
        assert seen["owned_in_worker"] is False
    finally:
        thread.join(10)
        conn_main.close()
    assert _rows(db_main) == ["main"]
    assert _rows(db_worker) == ["worker"]
