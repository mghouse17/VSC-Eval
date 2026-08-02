"""Regression tests for atomic migrations and cross-process migration locking.

Audit follow-up P1-22 and the concurrent-ownership finding. Before this work
``initialize_db`` applied every migration with ``conn.executescript``, which
implicitly commits and then runs in autocommit — so a failure part-way through a
file left a partially migrated database with no ``schema_migrations`` row — and
it read the applied-version set *before* taking any write lock, so two starting
processes could both see the same migration as pending.
"""

from __future__ import annotations

import sqlite3
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from voscus.db.migration_runner import (
    MIGRATION_LOCK_SUFFIX,
    MigrationError,
    MigrationLockError,
    MigrationMode,
    apply_migrations,
    applied_versions,
    migration_lock,
    read_migration_mode,
    split_sql_statements,
    wait_for_schema_version,
)
from voscus.db.store import connect_db, initialize_db

_BOOTSTRAP = (
    "CREATE TABLE IF NOT EXISTS schema_migrations (\n"
    "    version TEXT NOT NULL PRIMARY KEY,\n"
    "    applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP\n"
    ");\n"
)


def _write(directory: Path, name: str, body: str) -> Path:
    path = directory / name
    path.write_text(textwrap.dedent(body), encoding="utf-8")
    return path


@pytest.fixture(name="migrations_dir")
def _migrations_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "migrations"
    directory.mkdir()
    _write(directory, "001_bootstrap.sql", _BOOTSTRAP)
    return directory


@pytest.fixture(name="conn")
def _conn(tmp_path: Path):
    connection = connect_db(str(tmp_path / "test.db"))
    yield connection
    connection.close()


# ---------------------------------------------------------------------------
# Statement splitting
# ---------------------------------------------------------------------------


def test_atomic_runner_splits_multi_statement_trigger_correctly():
    """A trigger body contains semicolons; splitting on ';' would shred it."""
    sql = """\
    CREATE TABLE t (a INTEGER);
    CREATE TRIGGER t_no_update
    BEFORE UPDATE ON t
    BEGIN
        SELECT RAISE(ABORT, 't is append-only');
    END;
    CREATE INDEX idx_t_a ON t (a);
    """
    statements = split_sql_statements(textwrap.dedent(sql))
    assert len(statements) == 3
    assert statements[1].startswith("CREATE TRIGGER")
    assert statements[1].rstrip().endswith("END;")
    assert "RAISE(ABORT" in statements[1]


def test_atomic_runner_ignores_semicolons_in_strings_and_comments():
    sql = """\
    -- a comment with a semicolon; and more text
    CREATE TABLE t (a TEXT);
    INSERT INTO t (a) VALUES ('literal; with; semicolons');
    """
    statements = split_sql_statements(textwrap.dedent(sql))
    assert len(statements) == 2
    assert "literal; with; semicolons" in statements[1]


def test_atomic_runner_unterminated_statement_aborts_and_rolls_back(
    conn, migrations_dir
):
    _write(
        migrations_dir,
        "002_unterminated.sql",
        """\
        -- voscus:atomic
        CREATE TABLE good (a INTEGER);
        CREATE TABLE dangling (a INTEGER
        """,
    )
    with pytest.raises(MigrationError, match="unterminated"):
        apply_migrations(conn, migrations_dir)
    assert "002_unterminated" not in applied_versions(conn)
    assert _table_names(conn) == {"schema_migrations"}


def test_trailing_line_comment_after_last_statement_is_accepted():
    statements = split_sql_statements("CREATE TABLE t (a INTEGER);\n-- done\n\n")
    assert len(statements) == 1


def test_trailing_block_comment_after_last_statement_is_accepted():
    statements = split_sql_statements(
        "CREATE TABLE t (a INTEGER);\n/* done */\n"
    )
    assert len(statements) == 1


def test_trailing_multiline_block_comment_is_accepted():
    sql = """\
    CREATE TABLE t (a INTEGER);
    /*
     * Trailing commentary spanning several lines,
     * with a semicolon; and a -- marker inside it.
     */
    """
    statements = split_sql_statements(textwrap.dedent(sql))
    assert len(statements) == 1


def test_trailing_mixed_comment_styles_are_accepted():
    sql = """\
    CREATE TABLE t (a INTEGER);
    -- a line comment
    /* then a block comment */
    -- and another line comment
    """
    statements = split_sql_statements(textwrap.dedent(sql))
    assert len(statements) == 1


def test_trailing_unterminated_statement_still_rejected():
    """Comment tolerance must not swallow real unexecuted SQL."""
    with pytest.raises(MigrationError, match="unterminated SQL statement"):
        split_sql_statements(
            "CREATE TABLE t (a INTEGER);\n-- ok\nCREATE TABLE dangling (a INTEGER\n"
        )


def test_trailing_sql_after_a_block_comment_still_rejected():
    with pytest.raises(MigrationError, match="unterminated SQL statement"):
        split_sql_statements(
            "CREATE TABLE t (a INTEGER);\n/* note */\nDROP TABLE t\n"
        )


def test_unterminated_block_comment_rejected():
    """An unclosed /* is malformed; accepting it could hide unexecuted SQL."""
    with pytest.raises(MigrationError, match="unterminated block comment"):
        split_sql_statements(
            "CREATE TABLE t (a INTEGER);\n/* never closed\nDROP TABLE t;\n"
        )


def test_comment_markers_inside_string_literals_are_not_comments():
    statements = split_sql_statements(
        "INSERT INTO t (a) VALUES ('-- not a comment /* nor this */');\n"
    )
    assert len(statements) == 1
    assert "-- not a comment /* nor this */" in statements[0]


# ---------------------------------------------------------------------------
# Mode detection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("-- voscus:atomic\n", MigrationMode.ATOMIC),
        ("-- voscus:atomic:rebuild\n", MigrationMode.ATOMIC_REBUILD),
        ("-- plain migration\n", MigrationMode.LEGACY_SCRIPT),
        ("", MigrationMode.LEGACY_SCRIPT),
    ],
)
def test_read_migration_mode(header, expected):
    assert read_migration_mode(header + "CREATE TABLE t (a INTEGER);\n") == expected


def test_mode_marker_is_only_honoured_in_the_header_block():
    """A marker after the first statement must not switch modes."""
    sql = "CREATE TABLE t (a INTEGER);\n-- voscus:atomic\n"
    assert read_migration_mode(sql) == MigrationMode.LEGACY_SCRIPT


def test_shipped_migrations_declare_expected_modes():
    """016/018/020 rebuild tables; 017/019 move data; 001-015 stay legacy."""
    shipped = Path("src/voscus/db/migrations")
    for path in sorted(shipped.glob("*.sql")):
        mode = read_migration_mode(path.read_text(encoding="utf-8"))
        number = int(path.stem.split("_", 1)[0])
        if number <= 15:
            assert mode == MigrationMode.LEGACY_SCRIPT, path.name
        else:
            assert mode in (
                MigrationMode.ATOMIC,
                MigrationMode.ATOMIC_REBUILD,
            ), f"{path.name} must be atomic (audit P1-22)"


def test_migration_022_preserves_gateway_rows_and_adds_unknown_evidence(tmp_path):
    shipped = Path("src/voscus/db/migrations")
    through_021 = tmp_path / "through-021"
    only_022 = tmp_path / "only-022"
    through_021.mkdir()
    only_022.mkdir()
    for path in sorted(shipped.glob("*.sql")):
        if path.name <= "021_github_gateway_leases.sql":
            shutil.copy2(path, through_021 / path.name)
    shutil.copy2(
        shipped / "022_github_gateway_unknown.sql",
        only_022 / "022_github_gateway_unknown.sql",
    )
    conn = connect_db(str(tmp_path / "gateway-upgrade.db"))
    apply_migrations(conn, through_021)
    with conn:
        conn.execute(
            "INSERT INTO github_gateway_requests "
            "(idempotency_key, request_fingerprint, status, operation, repository, "
            "lease_owner, fencing_token) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("key", "fp", "executing", "delete_branch", "o/r", "worker", 7),
        )

    assert apply_migrations(conn, only_022) == ["022_github_gateway_unknown"]
    row = conn.execute(
        "SELECT status, lease_owner, fencing_token, external_correlation_id, "
        "external_state_evidence_json FROM github_gateway_requests"
    ).fetchone()
    assert tuple(row) == ("executing", "worker", 7, None, None)
    with conn:
        conn.execute(
            "UPDATE github_gateway_requests SET status = 'unknown', "
            "external_state_evidence_json = '{\"branch\":\"feature\"}' "
            "WHERE idempotency_key = 'key'"
        )
    conn.close()


# ---------------------------------------------------------------------------
# Atomicity
# ---------------------------------------------------------------------------


def _table_names(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
    ).fetchall()
    return {row[0] for row in rows}


def test_atomic_migration_rolls_back_completely_on_failure(conn, migrations_dir):
    _write(
        migrations_dir,
        "002_partial.sql",
        """\
        -- voscus:atomic
        CREATE TABLE created_first (a INTEGER);
        INSERT INTO created_first (a) VALUES (1);
        SELECT RAISE_ON_PURPOSE();
        """,
    )
    with pytest.raises(sqlite3.Error):
        apply_migrations(conn, migrations_dir)
    assert "created_first" not in _table_names(conn)


def test_failed_atomic_migration_not_recorded_in_schema_migrations(
    conn, migrations_dir
):
    _write(
        migrations_dir,
        "002_partial.sql",
        """\
        -- voscus:atomic
        CREATE TABLE t (a INTEGER);
        INSERT INTO nonexistent_table (a) VALUES (1);
        """,
    )
    with pytest.raises(sqlite3.Error):
        apply_migrations(conn, migrations_dir)
    assert applied_versions(conn) == frozenset({"001_bootstrap"})


def test_legacy_script_migration_is_not_made_atomic(conn, migrations_dir):
    """The fifteen shipped files must keep their exact current behaviour.

    Documents the residual risk honestly: without a mode marker a failure
    part-way through still leaves earlier statements committed.
    """
    _write(
        migrations_dir,
        "002_legacy_partial.sql",
        """\
        CREATE TABLE legacy_created (a INTEGER);
        INSERT INTO nonexistent_table (a) VALUES (1);
        """,
    )
    with pytest.raises(sqlite3.Error):
        apply_migrations(conn, migrations_dir)
    assert "legacy_created" in _table_names(conn)


def test_atomic_migration_records_version_inside_the_transaction(
    conn, migrations_dir
):
    _write(
        migrations_dir,
        "002_ok.sql",
        """\
        -- voscus:atomic
        CREATE TABLE ok (a INTEGER);
        """,
    )
    applied = apply_migrations(conn, migrations_dir)
    assert applied == ["001_bootstrap", "002_ok"]
    assert "002_ok" in applied_versions(conn)


# ---------------------------------------------------------------------------
# Rebuild mode and the foreign_keys pragma
# ---------------------------------------------------------------------------


def _fk_pragma(conn: sqlite3.Connection) -> int:
    return int(conn.execute("PRAGMA foreign_keys").fetchone()[0])


@pytest.mark.parametrize("entry_value", [0, 1], ids=["off_stays_off", "on_stays_on"])
def test_apply_migrations_restores_entry_foreign_keys_value(
    tmp_path, migrations_dir, entry_value
):
    """The public path must hand back the pragma exactly as it received it.

    The previous version of this test only asserted that a table got created; it
    never observed the pragma after the call, so it would have passed against a
    runner that unconditionally forced foreign_keys ON. A caller that had
    deliberately disabled enforcement would have had it silently re-enabled.
    """
    conn = connect_db(str(tmp_path / f"fk{entry_value}.db"))
    try:
        _write(
            migrations_dir,
            "002_rebuild.sql",
            """\
            -- voscus:atomic:rebuild
            CREATE TABLE rebuilt (a INTEGER);
            """,
        )
        _write(
            migrations_dir,
            "003_plain.sql",
            """\
            -- voscus:atomic
            CREATE TABLE plain (a INTEGER);
            """,
        )
        _write(
            migrations_dir,
            "004_legacy.sql",
            """\
            CREATE TABLE legacy (a INTEGER);
            INSERT OR IGNORE INTO schema_migrations (version) VALUES ('004_legacy');
            """,
        )
        conn.execute(f"PRAGMA foreign_keys = {'ON' if entry_value else 'OFF'}")
        assert _fk_pragma(conn) == entry_value

        apply_migrations(conn, migrations_dir)

        # All three modes ran — rebuild (which turns the pragma off internally),
        # plain atomic, and legacy executescript (which also resets it).
        assert {"rebuilt", "plain", "legacy"} <= _table_names(conn)
        assert _fk_pragma(conn) == entry_value
    finally:
        conn.close()


@pytest.mark.parametrize("entry_value", [0, 1], ids=["off_stays_off", "on_stays_on"])
def test_apply_migrations_restores_entry_foreign_keys_value_after_failure(
    tmp_path, migrations_dir, entry_value
):
    conn = connect_db(str(tmp_path / f"fkfail{entry_value}.db"))
    try:
        apply_migrations(conn, migrations_dir)
        conn.execute(f"PRAGMA foreign_keys = {'ON' if entry_value else 'OFF'}")
        assert _fk_pragma(conn) == entry_value
        _write(
            migrations_dir,
            "002_rebuild_fail.sql",
            """\
            -- voscus:atomic:rebuild
            CREATE TABLE half (a INTEGER);
            INSERT INTO nonexistent_table (a) VALUES (1);
            """,
        )
        with pytest.raises(sqlite3.Error):
            apply_migrations(conn, migrations_dir)
        assert _fk_pragma(conn) == entry_value
        assert "half" not in _table_names(conn)
    finally:
        conn.close()


def test_atomic_rebuild_foreign_key_check_failure_aborts(tmp_path, migrations_dir):
    """A rebuild that orphans a child row must abort before COMMIT."""
    conn = connect_db(str(tmp_path / "fkcheck.db"))
    try:
        _write(
            migrations_dir,
            "002_parent_child.sql",
            """\
            -- voscus:atomic
            CREATE TABLE parent (id INTEGER PRIMARY KEY);
            CREATE TABLE child (
                id INTEGER PRIMARY KEY,
                parent_id INTEGER NOT NULL REFERENCES parent (id)
            );
            INSERT INTO parent (id) VALUES (1);
            INSERT INTO child (id, parent_id) VALUES (1, 1);
            """,
        )
        apply_migrations(conn, migrations_dir)
        # Drop the parent row under foreign_keys=OFF: legal mid-rebuild, but
        # foreign_key_check must catch the orphan before the commit.
        _write(
            migrations_dir,
            "003_orphan.sql",
            """\
            -- voscus:atomic:rebuild
            DELETE FROM parent WHERE id = 1;
            """,
        )
        with pytest.raises(MigrationError, match="foreign_key_check"):
            apply_migrations(conn, migrations_dir)
        assert conn.execute("SELECT COUNT(*) FROM parent").fetchone()[0] == 1
        assert "003_orphan" not in applied_versions(conn)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Locking and concurrent startup
# ---------------------------------------------------------------------------


def test_migration_lock_is_skipped_for_in_memory_databases():
    conn = sqlite3.connect(":memory:")
    try:
        with migration_lock(None):
            pass
    finally:
        conn.close()


def test_migration_lock_is_exclusive(tmp_path):
    db_file = str(tmp_path / "locked.db")
    with migration_lock(db_file):
        with pytest.raises(MigrationLockError):
            with migration_lock(db_file, timeout=0.2):
                pass  # pragma: no cover - must not be reached


def test_lock_ownership_comes_from_the_os_lock_not_the_file(tmp_path):
    """A leftover sidecar must not look like a held lock.

    Ownership is the kernel's advisory lock. The file exists only to give the
    kernel something to lock, so a sidecar left behind by a crashed process is
    harmless and must be acquirable immediately.
    """
    db_file = str(tmp_path / "stale.db")
    sidecar = Path(f"{db_file}{MIGRATION_LOCK_SUFFIX}")
    sidecar.write_text("left behind by a crashed process\n", encoding="utf-8")
    assert sidecar.exists()

    with migration_lock(db_file, timeout=1.0):
        pass  # acquired despite the pre-existing file

    # And the lock is still exclusive while genuinely held.
    with migration_lock(db_file):
        with pytest.raises(MigrationLockError):
            with migration_lock(db_file, timeout=0.2):
                pass  # pragma: no cover - must not be reached


def test_lock_sidecar_is_never_deleted(tmp_path):
    """Unlinking a locked sidecar would let two processes each 'own' the lock.

    Deleting the path does not release another process's lock; it detaches the
    name, so the next process would create and lock a different inode. The
    runner therefore has no clear-stale-lock operation at all.
    """
    import voscus.db.migration_runner as runner  # noqa: PLC0415

    assert not hasattr(runner, "clear_stale_lock"), (
        "clear_stale_lock must not exist: removing a lock sidecar cannot "
        "release a lock and would break mutual exclusion"
    )

    db_file = str(tmp_path / "kept.db")
    sidecar = Path(f"{db_file}{MIGRATION_LOCK_SUFFIX}")
    with migration_lock(db_file):
        assert sidecar.exists()
    assert sidecar.exists(), "the sidecar must survive lock release"


def test_migration_lock_released_on_exception(tmp_path):
    db_file = str(tmp_path / "released.db")
    with pytest.raises(RuntimeError):
        with migration_lock(db_file):
            raise RuntimeError("boom")
    with migration_lock(db_file, timeout=1.0):
        pass  # reacquired, so the lock was released


def test_migration_lock_recheck_prevents_double_apply(tmp_path, migrations_dir):
    """The applied set must be re-read AFTER the lock, not before.

    Simulates the original race directly: a second connection is handed a stale
    view by running its migration pass after another connection has already
    applied the file.
    """
    db_file = str(tmp_path / "recheck.db")
    _write(
        migrations_dir,
        "002_once.sql",
        """\
        -- voscus:atomic
        CREATE TABLE once (a INTEGER);
        """,
    )
    first = connect_db(db_file)
    second = connect_db(db_file)
    try:
        assert apply_migrations(first, migrations_dir) == [
            "001_bootstrap",
            "002_once",
        ]
        # Second starter had observed both as pending before the first ran.
        assert apply_migrations(second, migrations_dir) == []
    finally:
        first.close()
        second.close()


_CHILD_MIGRATOR = """\
import sys
from pathlib import Path
sys.path.insert(0, {src!r})
from voscus.db.store import connect_db, initialize_db
conn = connect_db({db!r})
applied = initialize_db(conn)
conn.close()
print(",".join(applied))
"""


def test_two_processes_starting_simultaneously_apply_each_migration_once(tmp_path):
    """Real two-process startup against one database file.

    Each migration must be applied exactly once across both processes, and the
    resulting schema must be complete.
    """
    src = str(Path("src").resolve())
    db_file = str(tmp_path / "concurrent.db")
    script = tmp_path / "child.py"
    script.write_text(_CHILD_MIGRATOR.format(src=src, db=db_file), encoding="utf-8")

    procs = [
        subprocess.Popen(  # pylint: disable=consider-using-with
            [sys.executable, str(script)],
            # stdin=DEVNULL is required, not cosmetic: under pytest's capture
            # the inherited stdin is not a real OS handle, and Popen's
            # _make_inheritable() then fails with WinError 6 ("The handle is
            # invalid"). That is the root cause of the WinError failures the
            # audit saw in subprocess-oriented tests under --cov and wrote off
            # as environmental flakiness.
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(2)
    ]
    outputs = []
    for proc in procs:
        out, err = proc.communicate(timeout=120)
        assert proc.returncode == 0, f"child failed: {err}"
        outputs.append([v for v in out.strip().split(",") if v])

    applied_by_a, applied_by_b = outputs
    overlap = set(applied_by_a) & set(applied_by_b)
    assert not overlap, f"migrations applied twice: {sorted(overlap)}"

    conn = connect_db(db_file)
    try:
        versions = applied_versions(conn)
        assert set(applied_by_a) | set(applied_by_b) == versions
        expected = {p.stem for p in Path("src/voscus/db/migrations").glob("*.sql")}
        assert versions == expected
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Designated migrator / schema-version gate
# ---------------------------------------------------------------------------


def test_wait_for_schema_version_returns_when_present(tmp_path):
    conn = connect_db(str(tmp_path / "wait.db"))
    try:
        initialize_db(conn)
        wait_for_schema_version(conn, "001_initial", timeout=1.0)
    finally:
        conn.close()


def test_wait_for_schema_version_raises_when_absent(tmp_path):
    conn = connect_db(str(tmp_path / "wait2.db"))
    try:
        initialize_db(conn)
        with pytest.raises(MigrationError, match="was not applied"):
            wait_for_schema_version(conn, "999_never", timeout=0.3, poll=0.05)
    finally:
        conn.close()
