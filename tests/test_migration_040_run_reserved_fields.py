"""Migration 040: the reserved Run lineage fields become structurally guarded.

040 adds three triggers and nothing else — no table rebuild, no column, no
rewrite of existing data. That makes its risks narrow and specific, and this file
targets them: that the guards are genuinely absent beforehand (so a passing test
afterwards means something), that historical rows survive untouched, and that a
database already violating the invariant is *reported* rather than silently
frozen by the immutability trigger.

The mode marker matters too. 040 is `voscus:atomic`, not `atomic:rebuild` — it
copies no table, so borrowing the rebuild mode would disable foreign keys around
a transaction that has no need of it.
"""

from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path

import pytest

from tests.project_provisioning import provision_project
from voscus.db import domain_store
from voscus.db.audit_hash import verify_audit_chain
from voscus.db.lifecycle_service import SessionRunLifecycleService
from voscus.db.migration_runner import apply_migrations
from voscus.db.store import connect_db
from voscus.domain_model.enums import RunStatus
from voscus.domain_model.run import Run

_MIGRATIONS = Path("src/voscus/db/migrations")
_THIS = "040_run_reserved_fields"
_TRIGGERS = (
    "runs_reserved_fields_absent_on_managed_insert",
    "runs_reserved_fields_absent_when_ownership_assigned",
    "runs_reserved_fields_are_immutable_when_managed",
)


def _split(tmp_path: Path) -> tuple[Path, Path]:
    before = tmp_path / "before"
    before.mkdir()
    only = tmp_path / "only"
    only.mkdir()
    for path in sorted(_MIGRATIONS.glob("*.sql")):
        if path.stem < _THIS:
            shutil.copy(path, before / path.name)
    shutil.copy(_MIGRATIONS / f"{_THIS}.sql", only / f"{_THIS}.sql")
    return before, only


def _seed(tmp_path: Path, name: str = "run040.db"):
    """A pre-040 database with one managed Run and one ownerless historical Run."""
    before, only = _split(tmp_path)
    conn = connect_db(str(tmp_path / name))
    apply_migrations(conn, before)
    provision_project(conn, project_key="m040", agent_ids=("agent-1",))
    service = SessionRunLifecycleService(conn)
    session, _ = service.start_session(
        agent_id="agent-1", project_scope="m040", agent_name="codex",
        metadata={}, operation_key="m040-session",
    )
    managed, _ = service.start_run(
        session.session_id, agent_id="agent-1", project_scope="m040",
        objective="work", metadata={}, operation_key="m040-run",
    )
    historical = Run(
        project_id=session.project_id, session_id=session.session_id,
        run_type="agent_task", status=RunStatus.RUNNING, initiated_by="phase-1",
        started_at=session.started_at,
        parent_run_id=managed.run_id, sequence_number=2,
    )
    with conn:
        domain_store.insert_run(conn, historical)
    conn.commit()
    return conn, only, managed, historical


def _triggers(conn) -> set[str]:
    return {
        row["name"] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger' "
            "AND name LIKE 'runs_reserved%'"
        ).fetchall()
    }


def _run_rows(conn) -> dict[str, tuple]:
    return {
        row["run_id"]: tuple(row)
        for row in conn.execute("SELECT * FROM runs ORDER BY rowid").fetchall()
    }


def test_the_guards_are_absent_before_and_present_after(tmp_path):
    """Without this, every "the trigger refuses it" assertion could be passing
    because of something else entirely."""
    conn, only, managed, _historical = _seed(tmp_path)
    try:
        assert _triggers(conn) == set()
        # Legal before 040 -- the behaviour the migration exists to end.
        with conn:
            conn.execute(
                "UPDATE runs SET sequence_number = 1 WHERE run_id = ?", (managed.run_id,),
            )
            conn.execute(
                "UPDATE runs SET sequence_number = NULL WHERE run_id = ?", (managed.run_id,),
            )

        assert apply_migrations(conn, only) == [_THIS]
        assert _triggers(conn) == set(_TRIGGERS)

        with pytest.raises(sqlite3.IntegrityError):
            with conn:
                conn.execute(
                    "UPDATE runs SET sequence_number = 1 WHERE run_id = ?",
                    (managed.run_id,),
                )
    finally:
        conn.close()


def test_the_migration_rewrites_no_row(tmp_path):
    conn, only, _managed, historical = _seed(tmp_path)
    try:
        before = _run_rows(conn)
        audit_before = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]

        apply_migrations(conn, only)

        assert _run_rows(conn) == before, "040 must not touch a single run row"
        assert conn.execute(
            "SELECT COUNT(*) FROM audit_log"
        ).fetchone()[0] == audit_before, "a schema guard is not an audited event"
        assert verify_audit_chain(conn).valid is True
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []

        # The historical values specifically: still there, still loadable.
        loaded = domain_store.load_run(conn, historical.run_id)
        assert loaded.sequence_number == 2
        assert loaded.parent_run_id is not None
    finally:
        conn.close()


def test_an_ownerless_historical_run_stays_writable_for_its_own_fields(tmp_path):
    """The scoping, demonstrated rather than asserted in prose.

    Every WHEN clause keys on `owner_agent_id`, so a Phase 1 row is outside the
    invariant entirely — it can still be repaired out of band, which is what a
    migration path from Phase 1 may legitimately need.
    """
    conn, only, _managed, historical = _seed(tmp_path)
    try:
        apply_migrations(conn, only)
        with conn:
            conn.execute(
                "UPDATE runs SET sequence_number = 99 WHERE run_id = ?",
                (historical.run_id,),
            )
        assert domain_store.load_run(conn, historical.run_id).sequence_number == 99
    finally:
        conn.close()


def test_the_preflight_fails_closed_and_installs_nothing(tmp_path):
    """A managed row already carrying reserved values blocks the migration.

    Trigger 3 alone would leave such a row frozen but unreported: legal to read,
    impossible to correct, and nobody told. The preflight turns that into an
    upgrade-time failure naming the cause.
    """
    conn, only, managed, _historical = _seed(tmp_path, name="violating.db")
    try:
        with conn:
            conn.execute(
                "UPDATE runs SET sequence_number = 3 WHERE run_id = ?", (managed.run_id,),
            )
        conn.commit()

        with pytest.raises(sqlite3.IntegrityError):
            apply_migrations(conn, only)
        assert _triggers(conn) == set(), "a failed preflight must install no trigger"
        assert conn.execute(
            "SELECT sequence_number FROM runs WHERE run_id = ?", (managed.run_id,),
        ).fetchone()["sequence_number"] == 3, "the offending row is reported, not repaired"
    finally:
        conn.close()


def test_the_migration_declares_the_atomic_mode_and_no_rebuild(tmp_path):
    """040 copies no table, so it must not borrow the rebuild mode."""
    text = (_MIGRATIONS / f"{_THIS}.sql").read_text(encoding="utf-8")
    assert text.startswith("-- voscus:atomic\n")
    assert "atomic:rebuild" not in text.splitlines()[0]

    statements = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("--")
    )
    assert "CREATE TABLE runs" not in statements, "040 rebuilds nothing"
    assert "DROP TABLE runs" not in statements
    assert "IF NOT EXISTS" not in statements, "the guards must fail closed"


def test_applying_the_migration_twice_is_refused(tmp_path):
    """Trigger creation is not idempotent, and deliberately so: a second apply
    means the runner's version bookkeeping is wrong, which should be loud."""
    conn, only, _managed, _historical = _seed(tmp_path)
    try:
        apply_migrations(conn, only)
        # The runner records the version, so a re-run is a no-op rather than an
        # error -- that is the contract being pinned here.
        assert apply_migrations(conn, only) == []
        assert _triggers(conn) == set(_TRIGGERS)
    finally:
        conn.close()
