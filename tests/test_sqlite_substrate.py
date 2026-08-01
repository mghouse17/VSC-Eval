"""Multi-process SQLite substrate (audit P1-21).

Production connections previously set only ``PRAGMA foreign_keys = ON`` — no
WAL, no ``busy_timeout``. That is correct for exactly one writer and unsafe the
moment a second process touches the same file, which the reconciler does. These
tests pin the substrate and the retry helper's deliberately narrow scope.
"""

from __future__ import annotations

import ast
import sqlite3
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from tests.subprocess_support import run_isolated
from voscus.db.busy_retry import (
    SqliteBusyError,
    is_busy_error,
    run_db_only_with_retry,
)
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


def test_is_busy_error_discriminates_on_the_sqlite_message():
    assert is_busy_error(sqlite3.OperationalError("database is locked")) is True
    assert is_busy_error(sqlite3.OperationalError("no such table: x")) is False
    assert is_busy_error(sqlite3.IntegrityError("UNIQUE constraint failed")) is False
    assert is_busy_error(ValueError("nope")) is False


def test_retry_returns_on_first_success():
    calls = []

    def op():
        calls.append(1)
        return "done"

    assert run_db_only_with_retry(op, sleep=lambda _: None) == "done"
    assert len(calls) == 1


def test_retry_succeeds_after_transient_contention():
    attempts = {"n": 0}

    def op():
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise sqlite3.OperationalError("database is locked")
        return "ok"

    result = run_db_only_with_retry(
        op, max_retries=5, base_delay_ms=1, sleep=lambda _: None
    )
    assert result == "ok"
    assert attempts["n"] == 3


def test_sqlite_busy_retry_bounded_then_typed_error():
    attempts = {"n": 0}

    def op():
        attempts["n"] += 1
        raise sqlite3.OperationalError("database is locked")

    with pytest.raises(SqliteBusyError, match="remained locked"):
        run_db_only_with_retry(
            op, max_retries=3, base_delay_ms=1, sleep=lambda _: None
        )
    assert attempts["n"] == 4  # initial attempt + 3 retries, bounded


def test_non_busy_operational_error_is_not_retried():
    """A schema failure must not be mistaken for contention."""
    attempts = {"n": 0}

    def op():
        attempts["n"] += 1
        raise sqlite3.OperationalError("no such table: missing")

    with pytest.raises(sqlite3.OperationalError, match="no such table"):
        run_db_only_with_retry(op, max_retries=3, sleep=lambda _: None)
    assert attempts["n"] == 1


def test_integrity_error_is_not_retried():
    attempts = {"n": 0}

    def op():
        attempts["n"] += 1
        raise sqlite3.IntegrityError("UNIQUE constraint failed")

    with pytest.raises(sqlite3.IntegrityError):
        run_db_only_with_retry(op, max_retries=3, sleep=lambda _: None)
    assert attempts["n"] == 1


def test_retry_backoff_is_jittered():
    """Identical backoff would make two contenders collide every attempt."""
    delays: list[float] = []

    def op():
        raise sqlite3.OperationalError("database is locked")

    with pytest.raises(SqliteBusyError):
        run_db_only_with_retry(
            op, max_retries=3, base_delay_ms=100,
            sleep=delays.append, jitter=lambda: 0.5,
        )
    # base * 2**attempt * jitter, in seconds
    assert delays == [0.05, 0.1, 0.2]


def test_retry_is_never_applied_to_a_closure_that_dispatches():
    """Structural, not package-level: no retried closure may dispatch.

    The earlier version of this test asserted that whole packages never mention
    the helper. That became both wrong and useless once AgentRuntime legitimately
    retried its DB-only approval-claim transaction: agent_runtime contains BOTH
    orchestration and dispatch, so a package scan either fails on correct code or
    has to be loosened until it proves nothing.

    The invariant that actually matters is finer: whatever callable is handed to
    run_db_only_with_retry must not perform an external side effect. This walks
    the AST, resolves each retried callable to its definition, and rejects any
    that calls out to a connector, subprocess, or HTTP client — re-running a
    dispatch because the bookkeeping write was contended would duplicate a real
    side effect.
    """
    forbidden_attrs = {
        "execute",       # connector.execute(...) / executor.execute(...)
        "run",           # subprocess.run / process runner
        "Popen",
        "post", "get", "put", "patch", "delete", "request", "send",
        "forward",
    }
    # Attribute calls on the DB layer that are legitimate inside a retried
    # closure even though they share a name with a dispatch verb.
    allowed_receivers = {"self._conn", "conn", "cursor"}

    offenders: list[str] = []
    for module in Path("src/voscus").rglob("*.py"):
        tree = ast.parse(module.read_text(encoding="utf-8"), str(module))
        functions = {
            node.name: node
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and _callee_name(node) ==
                    "run_db_only_with_retry"):
                continue
            if not node.args:
                continue
            target = node.args[0]
            if not isinstance(target, ast.Name):
                offenders.append(
                    f"{module}: retried callable is not a named function; "
                    "it cannot be reviewed statically"
                )
                continue
            body = functions.get(target.id)
            if body is None:
                offenders.append(f"{module}: cannot resolve retried callable "
                                 f"{target.id!r}")
                continue
            for inner in ast.walk(body):
                if not isinstance(inner, ast.Call):
                    continue
                func = inner.func
                if isinstance(func, ast.Attribute) and func.attr in forbidden_attrs:
                    receiver = ast.unparse(func.value)
                    if receiver in allowed_receivers:
                        continue
                    offenders.append(
                        f"{module}:{inner.lineno} retried closure {target.id!r} "
                        f"calls {receiver}.{func.attr}(...)"
                    )
    assert not offenders, "retry must never wrap a dispatch: " + "; ".join(offenders)


def _callee_name(call: ast.Call) -> str | None:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return None


def test_pure_dispatch_packages_never_reference_the_retry_helper():
    """Packages that only dispatch must not mention it at all."""
    pure_dispatch = [
        Path("src/voscus/guarded_files"),
        Path("src/voscus/guarded_shell"),
        Path("src/voscus/guarded_git"),
        Path("src/voscus/github_gateway"),
        Path("src/voscus/connectors"),
        Path("src/voscus/transport"),
    ]
    offenders = [
        str(module)
        for package in pure_dispatch
        for module in package.rglob("*.py")
        if "run_db_only_with_retry" in module.read_text(encoding="utf-8")
    ]
    assert not offenders, offenders


def test_no_dispatch_path_is_wrapped_in_retry():
    """The helper's own module must stay dependency-free of dispatch code."""
    text = Path("src/voscus/db/busy_retry.py").read_text(encoding="utf-8")
    for forbidden in ("subprocess", "httpx", "guarded_", "github_gateway"):
        assert forbidden not in text, forbidden


# ---------------------------------------------------------------------------
# Real multi-process contention
# ---------------------------------------------------------------------------


_WRITER = """\
import sqlite3, sys, time
sys.path.insert(0, {src!r})
from voscus.db.store import connect_db
from voscus.db.busy_retry import run_db_only_with_retry

conn = connect_db({db!r})
tag = sys.argv[1]
written = 0
for i in range(40):
    def write():
        with conn:
            conn.execute(
                "INSERT INTO contended (owner, n) VALUES (?, ?)", (tag, i)
            )
    run_db_only_with_retry(write)
    written += 1
conn.close()
print(written)
"""


def test_two_processes_contending_on_shared_volume(tmp_path):
    """Two real processes writing the same file must both complete.

    Without WAL and busy_timeout this is where 'database is locked' appears.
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
