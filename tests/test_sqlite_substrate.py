"""Multi-process SQLite substrate (audit P1-21).

Production connections previously set only ``PRAGMA foreign_keys = ON`` — no
WAL, no ``busy_timeout``. That is correct for exactly one writer and unsafe the
moment a second process touches the same file, which the reconciler does. These
tests pin the substrate itself — WAL, ``busy_timeout``, foreign keys, and
durability across a hard crash.

They deliberately do **not** cover the application-level retry loop. That lives
in ``tests/test_retry_runtime_semantics.py`` (its runtime contract) and
``tests/test_retry_call_graph.py`` (its transitive safety).
"""

from __future__ import annotations

import sqlite3
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from tests.subprocess_support import run_isolated
from voscus.db.store import connect_db, initialize_db


# ---------------------------------------------------------------------------
# Pragmas
# ---------------------------------------------------------------------------


def test_wal_enabled_for_file_databases(tmp_path):
    conn = connect_db(str(tmp_path / "wal.db"))
    try:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert mode.lower() == "wal"
    finally:
        conn.close()


def test_wal_not_applied_to_memory_databases():
    """An in-memory database has no second process to contend with."""
    conn = connect_db(":memory:")
    try:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert mode.lower() != "wal"
    finally:
        conn.close()


def test_busy_timeout_set_on_every_connection(tmp_path):
    """Production and test connections must not diverge."""
    for path in (":memory:", str(tmp_path / "bt.db")):
        conn = connect_db(path)
        try:
            timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0]
            assert timeout > 0, path
        finally:
            conn.close()


def test_read_only_connection_does_not_attempt_wal(tmp_path):
    """Changing journal mode is a write; a read-only handle must not try."""
    db = tmp_path / "ro.db"
    writer = connect_db(str(db))
    try:
        initialize_db(writer)
    finally:
        writer.close()

    reader = connect_db(str(db), existing_only=True, read_only=True)
    try:
        assert reader.execute("PRAGMA busy_timeout").fetchone()[0] > 0
        with pytest.raises(sqlite3.OperationalError):
            reader.execute("CREATE TABLE nope (a INTEGER)")
    finally:
        reader.close()


def test_foreign_keys_still_enforced(tmp_path):
    conn = connect_db(str(tmp_path / "fk.db"))
    try:
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Bounded retry, and its scope
# ---------------------------------------------------------------------------


# The retry helper's own semantics now live with the boundary that owns it:
# tests/test_retry_runtime_semantics.py drives the real public operation under
# real lock contention, and tests/test_retry_call_graph.py proves transitively
# that nothing reachable from a retry root can produce an external effect.
#
# Three guards were removed here rather than kept alongside those, because each
# is strictly subsumed and would now give false assurance:
#   - test_retry_is_never_applied_to_a_closure_that_dispatches walked only the
#     retried function's own body, matched dispatch by verb name against a
#     hardcoded list, allowed any receiver *spelled* conn, and skipped the call
#     entirely when the callable was passed as a keyword argument;
#   - test_pure_dispatch_packages_never_reference_the_retry_helper was a
#     substring scan of six directories;
#   - test_no_dispatch_path_is_wrapped_in_retry grepped one file's text for four
#     words, and would have fired on a mention in a comment.


# ---------------------------------------------------------------------------
# Real multi-process contention
# ---------------------------------------------------------------------------


_WRITER = """\
import sqlite3, sys, time
sys.path.insert(0, {src!r})
from voscus.db.store import connect_db

conn = connect_db({db!r})
tag = sys.argv[1]
written = 0
for i in range(40):
    with conn:
        conn.execute(
            "INSERT INTO contended (owner, n) VALUES (?, ?)", (tag, i)
        )
    written += 1
conn.close()
print(written)
"""


def test_two_processes_contending_on_shared_volume(tmp_path):
    """Two real processes writing the same file must both complete.

    Without WAL and busy_timeout this is where 'database is locked' appears.

    Scope, stated plainly: this exercises the **substrate** — WAL plus
    ``busy_timeout`` — and deliberately does **not** exercise the application
    retry path. With the configured 5 s timeout two short writes simply
    serialise inside SQLite and the retry loop is never entered, so a test at
    this level cannot honestly claim to prove anything about it. The production
    retry path is proven in ``tests/test_retry_runtime_semantics.py``, which
    forces real contention with a deliberately short timeout.
    """
    db = tmp_path / "contended.db"
    setup = connect_db(str(db))
    try:
        initialize_db(setup)
        setup.execute(
            "CREATE TABLE contended (owner TEXT NOT NULL, n INTEGER NOT NULL)"
        )
        setup.commit()
    finally:
        setup.close()

    src = str(Path("src").resolve())
    script = tmp_path / "writer.py"
    script.write_text(_WRITER.format(src=src, db=str(db)), encoding="utf-8")

    procs = [
        subprocess.Popen(  # pylint: disable=consider-using-with
            [sys.executable, str(script), tag],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for tag in ("a", "b")
    ]
    for proc in procs:
        out, err = proc.communicate(timeout=180)
        assert proc.returncode == 0, f"writer failed: {err}"
        assert out.strip() == "40", out

    check = connect_db(str(db))
    try:
        total = check.execute("SELECT COUNT(*) FROM contended").fetchone()[0]
        assert total == 80
        per_owner = dict(
            check.execute("SELECT owner, COUNT(*) FROM contended GROUP BY owner")
        )
        assert per_owner == {"a": 40, "b": 40}
    finally:
        check.close()


_CRASHER = """\
import os, sys
sys.path.insert(0, {src!r})
from voscus.db.store import connect_db
conn = connect_db({db!r})
with conn:
    conn.execute("INSERT INTO contended (owner, n) VALUES ('crasher', 1)")
# Hard-exit without closing: simulates a crash after a committed write.
os._exit(0)
"""


def test_committed_write_survives_a_hard_crash(tmp_path):
    """WAL must not lose a committed write when a writer dies abruptly."""
    db = tmp_path / "crash.db"
    setup = connect_db(str(db))
    try:
        initialize_db(setup)
        setup.execute(
            "CREATE TABLE contended (owner TEXT NOT NULL, n INTEGER NOT NULL)"
        )
        setup.commit()
    finally:
        setup.close()

    script = tmp_path / "crasher.py"
    script.write_text(
        _CRASHER.format(src=str(Path("src").resolve()), db=str(db)), encoding="utf-8"
    )
    run_isolated([sys.executable, str(script)])

    check = connect_db(str(db))
    try:
        rows = check.execute(
            "SELECT COUNT(*) FROM contended WHERE owner = 'crasher'"
        ).fetchone()[0]
        assert rows == 1
    finally:
        check.close()


def test_reader_proceeds_during_an_open_write_transaction(tmp_path):
    """The point of WAL: a reader is not blocked by an in-flight writer."""
    db = tmp_path / "readers.db"
    writer = connect_db(str(db))
    reader = connect_db(str(db))
    try:
        initialize_db(writer)
        writer.execute("CREATE TABLE t (a INTEGER)")
        writer.execute("INSERT INTO t (a) VALUES (1)")
        writer.commit()

        writer.execute("BEGIN IMMEDIATE")
        writer.execute("INSERT INTO t (a) VALUES (2)")
        # Uncommitted, so the reader sees the pre-transaction snapshot — and
        # crucially is not blocked while doing so.
        assert reader.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 1
        writer.execute("COMMIT")
        assert reader.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 2
    finally:
        writer.close()
        reader.close()


def test_writer_script_is_syntactically_valid():
    """Guard the embedded child scripts against silent syntax rot."""
    for source in (_WRITER, _CRASHER):
        compile(
            textwrap.dedent(source).format(src="/tmp", db="/tmp/x.db"),
            "<child>",
            "exec",
        )
