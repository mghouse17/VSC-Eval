"""Migration application: statement splitting, atomicity, and cross-process locking.

Three defects in the original runner are addressed here (audit P1-22 and the
concurrent-ownership follow-up):

1. **No migration was atomic.** ``conn.executescript()`` implicitly commits any
   pending transaction and then runs in autocommit, so a failure part-way
   through a file left a partially migrated database with no ``schema_migrations``
   row. That is tolerable for a purely additive file and dangerous for one that
   rebuilds and copies a table — which migrations 016, 018 and 020 do to the
   audit ledger and the session/run tables.

2. **The applied-version check raced.** It read ``schema_migrations`` before
   taking any write lock, so two starting processes could both see a migration
   as pending and the second could apply it after the first committed.

3. **Statement splitting was never implemented safely.** Splitting on ``;``
   breaks trigger bodies (``BEGIN ... END;``) and semicolons inside string
   literals and comments — both of which the shipped migrations contain.

Modes are declared by a header comment in the migration file itself:

``-- voscus:atomic``
    Statements run inside one ``BEGIN IMMEDIATE``; the ``schema_migrations``
    insert is part of that transaction; any exception rolls the whole file back.

``-- voscus:atomic:rebuild``
    For table recreates, which need ``PRAGMA foreign_keys = OFF`` — a pragma
    that is a no-op inside a transaction and must therefore be set outside it.
    Sequence: remember the current ``foreign_keys`` value, set it OFF, ``BEGIN
    IMMEDIATE``, run statements, ``PRAGMA foreign_key_check`` (any returned row
    aborts), record the version, ``COMMIT``, restore the remembered value. On
    any error: ``ROLLBACK`` then restore. The original value is restored, never
    unconditionally forced ON.

No declaration
    Legacy ``executescript`` behaviour, byte-for-byte. The fifteen shipped
    migrations keep this path so their behaviour is unchanged. They are still
    protected from *concurrent* appliers by the lock below; the residual risk of
    a crash midway through one of them is pre-existing and unchanged.
"""

from __future__ import annotations

import sqlite3
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Sequence

__all__ = [
    "MigrationError",
    "MigrationLockError",
    "MigrationMode",
    "split_sql_statements",
    "read_migration_mode",
    "migration_lock",
    "apply_migrations",
    "applied_versions",
    "MIGRATION_LOCK_SUFFIX",
]

MIGRATION_LOCK_SUFFIX = ".migrate.lock"

# Bounded wait for the cross-process migration lock. A starting process that
# cannot get the lock within this window fails loudly rather than proceeding
# against a database another process is actively migrating.
_LOCK_TIMEOUT_SECONDS = 60.0
_LOCK_POLL_SECONDS = 0.05


class MigrationError(RuntimeError):
    """A migration could not be applied; the transaction was rolled back."""


class MigrationLockError(MigrationError):
    """The cross-process migration lock could not be acquired in time."""


class MigrationMode:
    """Declared application mode for one migration file."""

    LEGACY_SCRIPT = "legacy_script"
    ATOMIC = "atomic"
    ATOMIC_REBUILD = "atomic_rebuild"


_MODE_MARKERS = (
    # Longest marker first: "atomic:rebuild" also contains "atomic".
    ("-- voscus:atomic:rebuild", MigrationMode.ATOMIC_REBUILD),
    ("-- voscus:atomic", MigrationMode.ATOMIC),
)


def read_migration_mode(sql: str) -> str:
    """Return the mode declared by a migration's header comments.

    Only the leading comment block is inspected, so the marker cannot be
    smuggled in from the middle of a statement or a string literal.
    """
    for raw in sql.splitlines():
        line = raw.strip()
        if not line:
            continue
        if not line.startswith("--"):
            break  # first non-comment line ends the header block
        for marker, mode in _MODE_MARKERS:
            if line.startswith(marker):
                return mode
    return MigrationMode.LEGACY_SCRIPT


class _UnterminatedBlockComment(Exception):
    """A ``/*`` in the trailing fragment is never closed."""


def _strip_sql_comments(text: str) -> str:
    """Return ``text`` with SQL comments removed.

    Handles ``--`` to end of line and ``/* ... */`` spans including multiline
    ones, and does not treat comment markers inside single-quoted string
    literals as comments. Raises :class:`_UnterminatedBlockComment` when a
    block comment is opened and never closed — that is malformed input, and
    silently accepting it would let arbitrary unexecuted SQL sit at the end of a
    migration while the runner reported success.
    """
    out: list[str] = []
    i = 0
    length = len(text)
    while i < length:
        ch = text[i]
        if ch == "'":  # string literal: '' is an escaped quote
            out.append(ch)
            i += 1
            while i < length:
                out.append(text[i])
                if text[i] == "'":
                    if i + 1 < length and text[i + 1] == "'":
                        out.append(text[i + 1])
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if text.startswith("--", i):
            newline = text.find("\n", i)
            if newline == -1:
                break
            i = newline + 1
            out.append("\n")
            continue
        if text.startswith("/*", i):
            close = text.find("*/", i + 2)
            if close == -1:
                raise _UnterminatedBlockComment()
            i = close + 2
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _is_only_comments_or_blank(text: str) -> bool:
    """Whether the trailing fragment holds nothing but comments and whitespace.

    A migration is allowed to end with commentary after its final semicolon —
    line comments, block comments, or both. Anything else at the end is an
    unterminated statement and must abort the file.
    """
    return not _strip_sql_comments(text).strip()


def split_sql_statements(sql: str) -> list[str]:
    """Split a migration into complete SQL statements.

    Uses ``sqlite3.complete_statement`` — the same check the ``sqlite3`` shell
    uses — rather than splitting on ``;``. That keeps multi-statement trigger
    bodies (``CREATE TRIGGER ... BEGIN ...; ... END;``) intact and ignores
    semicolons inside string literals and comments.

    Raises MigrationError if the file ends with an unterminated statement.
    """
    statements: list[str] = []
    buffer = ""
    for line in sql.splitlines(keepends=True):
        buffer += line
        if buffer.strip() and sqlite3.complete_statement(buffer):
            statements.append(buffer.strip())
            buffer = ""
    try:
        trailing_is_comment_only = _is_only_comments_or_blank(buffer)
    except _UnterminatedBlockComment as exc:
        raise MigrationError(
            "migration ends with an unterminated block comment; "
            "the file was not applied"
        ) from exc
    if not trailing_is_comment_only:
        raise MigrationError(
            "migration ends with an unterminated SQL statement; "
            "the file was not applied"
        )
    return statements


def database_path(conn: sqlite3.Connection) -> str | None:
    """Return the file backing the ``main`` schema, or None for in-memory."""
    try:
        for row in conn.execute("PRAGMA database_list").fetchall():
            # (seq, name, file)
            name = row[1]
            file = row[2]
            if name == "main":
                return file or None
    except sqlite3.Error:  # pragma: no cover - defensive
        return None
    return None


def _lock_exclusive(handle) -> bool:
    """Try once to take an exclusive advisory lock. True on success."""
    try:
        if sys.platform == "win32":
            import msvcrt  # pylint: disable=import-outside-toplevel,import-error

            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl  # pylint: disable=import-outside-toplevel,import-error

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def _unlock(handle) -> None:
    try:
        if sys.platform == "win32":
            import msvcrt  # pylint: disable=import-outside-toplevel,import-error

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl  # pylint: disable=import-outside-toplevel,import-error

            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    except OSError:  # pragma: no cover - best effort on release
        pass


@contextmanager
def migration_lock(
    db_file: str | None, *, timeout: float = _LOCK_TIMEOUT_SECONDS
) -> Iterator[None]:
    """Hold a cross-process advisory lock for the whole migration sequence.

    Serialises migration application across processes, which is what makes the
    post-acquisition version recheck in :func:`apply_migrations` sufficient. An
    in-memory database has no shared file and no other process can reach it, so
    locking is skipped.

    Uses ``msvcrt.locking`` on Windows and ``fcntl.flock`` elsewhere — stdlib
    only, no new dependency.

    **Ownership lives in the OS lock, never in the file.** The sidecar exists
    only to give the kernel something to lock; its presence says nothing about
    whether anyone holds the lock, and its absence says nothing either. A
    sidecar left behind by a crashed process is therefore harmless — the next
    process opens the same path and acquires the lock immediately, because the
    kernel released it when the crashed process's descriptors closed.

    Consequently the sidecar is **never deleted**. There is no "clear the stale
    lock" operation and there must not be one: unlinking a file another process
    currently holds a lock on does not release that lock, it just detaches the
    name. A subsequent process would then create a *new* file at the same path
    and lock that instead — two processes each holding a valid lock on a
    different inode, both believing they own the migration sequence. Leaving the
    sidecar in place is what keeps the lock meaningful.
    """
    if not db_file:
        yield
        return

    lock_path = Path(f"{db_file}{MIGRATION_LOCK_SUFFIX}")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    # Opened "a+" so the file is created if absent and never truncated: another
    # process may be holding a lock on it right now.
    with open(lock_path, "a+", encoding="utf-8") as handle:
        handle.seek(0)
        deadline = time.monotonic() + timeout
        while not _lock_exclusive(handle):
            if time.monotonic() >= deadline:
                raise MigrationLockError(
                    f"could not acquire the migration lock within {timeout:g}s; "
                    f"another process may be migrating {db_file}"
                )
            time.sleep(_LOCK_POLL_SECONDS)
        try:
            yield
        finally:
            handle.seek(0)
            _unlock(handle)


def applied_versions(conn: sqlite3.Connection) -> frozenset[str]:
    """Return the set of already-applied migration versions.

    An empty set when ``schema_migrations`` does not exist yet — the first
    migration creates it.
    """
    try:
        rows = conn.execute("SELECT version FROM schema_migrations").fetchall()
    except sqlite3.Error:
        return frozenset()
    return frozenset(row[0] for row in rows)


def _record_version(conn: sqlite3.Connection, version: str) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO schema_migrations (version) VALUES (?)", (version,)
    )


def _apply_atomic(
    conn: sqlite3.Connection, version: str, statements: Sequence[str], *, rebuild: bool
) -> None:
    """Apply one migration inside a single transaction.

    ``rebuild`` additionally disables foreign keys around the transaction (a
    pragma is a no-op inside one) and runs ``PRAGMA foreign_key_check`` before
    committing. The original ``foreign_keys`` value is captured and restored on
    both the success and the failure path.
    """
    previous_fk: int | None = None
    if rebuild:
        row = conn.execute("PRAGMA foreign_keys").fetchone()
        previous_fk = int(row[0]) if row is not None else 1
        conn.execute("PRAGMA foreign_keys = OFF")
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            for statement in statements:
                conn.execute(statement)
            if rebuild:
                violations = conn.execute("PRAGMA foreign_key_check").fetchall()
                if violations:
                    raise MigrationError(
                        f"{version}: foreign_key_check reported "
                        f"{len(violations)} violation(s); rolled back"
                    )
            _record_version(conn, version)
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
    finally:
        if rebuild and previous_fk is not None:
            conn.execute(f"PRAGMA foreign_keys = {'ON' if previous_fk else 'OFF'}")


def apply_migrations(
    conn: sqlite3.Connection, migrations_dir: Path, *, lock_timeout: float | None = None
) -> list[str]:
    """Apply every pending migration in lexicographic order. Returns those applied.

    The whole sequence runs under :func:`migration_lock`, and the applied-version
    set is read **after** the lock is held — without that recheck two starting
    processes could each observe the same migration as pending.

    The connection's ``foreign_keys`` setting is captured here and restored
    verbatim in ``finally`` — whatever it was, success or failure.
    """
    paths = sorted(migrations_dir.glob("*.sql"), key=lambda p: p.name)
    db_file = database_path(conn)
    saved_isolation = conn.isolation_level
    entry_row = conn.execute("PRAGMA foreign_keys").fetchone()
    entry_foreign_keys = int(entry_row[0]) if entry_row is not None else 1
    applied: list[str] = []
    kwargs = {} if lock_timeout is None else {"timeout": lock_timeout}
    try:
        # Explicit transaction control: sqlite3's implicit BEGIN would collide
        # with the BEGIN IMMEDIATE issued per atomic migration.
        conn.isolation_level = None
        with migration_lock(db_file, **kwargs):
            # Re-read AFTER acquiring the lock: the holder before us may have
            # applied some or all of these.
            already = applied_versions(conn)
            for path in paths:
                version = path.stem
                if version in already:
                    continue
                sql = path.read_text(encoding="utf-8")
                mode = read_migration_mode(sql)
                if mode == MigrationMode.LEGACY_SCRIPT:
                    conn.executescript(sql)
                    # Every shipped migration ends with its own
                    # "INSERT OR IGNORE INTO schema_migrations", so this is a
                    # no-op for all fifteen. It is done here as well so the
                    # runner does not silently re-apply a file that forgot to
                    # record itself — which would loop forever on every start.
                    _record_version(conn, version)
                else:
                    _apply_atomic(
                        conn,
                        version,
                        split_sql_statements(sql),
                        rebuild=(mode == MigrationMode.ATOMIC_REBUILD),
                    )
                applied.append(version)
    finally:
        conn.isolation_level = saved_isolation
        # Restore the caller's foreign_keys setting EXACTLY as it was on entry,
        # on both the success and the failure path. executescript() and rebuild
        # migrations can leave the pragma off, so it does have to be reset — but
        # forcing it ON unconditionally would silently turn enforcement on for a
        # caller that had deliberately turned it off, which is a behaviour change
        # the runner has no business making.
        conn.execute(f"PRAGMA foreign_keys = {'ON' if entry_foreign_keys else 'OFF'}")
    return applied


def wait_for_schema_version(
    conn: sqlite3.Connection, version: str, *, timeout: float, poll: float = 0.25
) -> None:
    """Block until ``version`` is recorded, or raise MigrationError.

    Used by processes that must NOT migrate — the reconciler is a designated
    non-migrator, so it waits for the web service to finish rather than racing
    it, and fails rather than operating against an older schema.
    """
    deadline = time.monotonic() + timeout
    while True:
        if version in applied_versions(conn):
            return
        if time.monotonic() >= deadline:
            raise MigrationError(
                f"schema version {version!r} was not applied within {timeout:g}s; "
                "refusing to run against an older schema"
            )
        time.sleep(poll)
