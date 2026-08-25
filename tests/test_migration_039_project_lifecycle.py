"""Migration 039: Project lifecycle events, and Project structural immutability.

039 rebuilds ``audit_log`` to widen its ``event_type`` CHECK, and a rebuild is
precisely where an event type gets lost. The list had to be copied from
migration **036** -- the most recent audit_log rebuild -- and not from 032, the
most recent one that happened to concern Projects. 032 predates
``hierarchy_link_rejected`` (034) and ``action_relationship_recorded`` (036).

The failure mode is asymmetric and worth stating, because only one half is
loud. On a database already holding rows of a dropped type the CHECK fails and
the atomic rebuild rolls back -- fail-closed, obvious. On a database holding
none it succeeds with a silently NARROWED vocabulary, and the next writer of
that type fails at runtime, far from the cause. So the fixture below seeds both
types **before** applying 039: without those rows the wrong-source mistake would
pass this file.
"""

from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path

import pytest

from voscus.db import domain_store
from voscus.db.audit_hash import verify_audit_chain
from voscus.db.migration_runner import apply_migrations
from voscus.db.store import DatabaseError, append_audit_event, connect_db
from voscus.domain_model.action import ActorRef
from voscus.domain_model.enums import ActorType, ProjectStatus, RunStatus
from voscus.domain_model.project import Project
from voscus.domain_model.run import Run
from voscus.domain_model.session import Session

_MIGRATIONS = Path("src/voscus/db/migrations")
_THIS = "039_project_lifecycle"

_NEW_EVENTS = ("project_updated", "project_archived")
# Added after 032, so they exist only if 039 sourced its CHECK from 036.
_LATER_EVENTS = ("hierarchy_link_rejected", "action_relationship_recorded")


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


def _seed(tmp_path: Path, name: str = "lifecycle.db"):
    """A pre-039 database carrying every event type 039 must preserve."""
    before, only = _split(tmp_path)
    conn = connect_db(str(tmp_path / name))
    apply_migrations(conn, before)

    project = Project(name="historical", created_by="agent-1", description=None)
    session = Session(
        project_id=project.project_id, source="test",
        actor=ActorRef(actor_type=ActorType.AGENT, actor_id="agent-1"),
    )
    run = Run(
        project_id=project.project_id, session_id=session.session_id,
        run_type="agent_task", status=RunStatus.RUNNING, initiated_by="agent-1",
    )
    with conn:
        domain_store.insert_project(conn, project)
        domain_store.insert_session(conn, session)
        domain_store.insert_run(conn, run)
        # Written through the real append path so previous_hash/entry_hash are
        # genuine -- a raw INSERT would make the chain assertion vacuous.
        append_audit_event(
            conn, event_type="policy_reloaded", actor_type="admin", actor_id="root",
            metadata={"seed": 1},
        )
        for event_type in _LATER_EVENTS:
            append_audit_event(
                conn, event_type=event_type, actor_type="system",
                actor_id="voscus-core", metadata={"seed": event_type},
            )
    return conn, only, project


def _audit_snapshot(conn) -> list[tuple]:
    return [
        tuple(row) for row in conn.execute("SELECT rowid, * FROM audit_log ORDER BY rowid")
    ]


def test_the_migration_preserves_every_audit_row_byte_for_byte(tmp_path):
    conn, only, _project = _seed(tmp_path)
    try:
        before = _audit_snapshot(conn)
        assert len(before) == 3
        assert verify_audit_chain(conn).valid is True

        assert apply_migrations(conn, only) == [_THIS]

        after = _audit_snapshot(conn)
        assert after == before, "039 must not rewrite or reorder a single audit row"
        assert verify_audit_chain(conn).valid is True
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        conn.close()


def test_the_types_added_after_032_survive_the_rebuild(tmp_path):
    """The wrong-source regression, made loud.

    These rows exist before 039 runs. A CHECK copied from 032 would not admit
    them, so the rebuild's INSERT fails and the whole atomic migration rolls
    back -- this test then fails on the migration itself rather than months
    later on the first writer.
    """
    conn, only, _project = _seed(tmp_path)
    try:
        apply_migrations(conn, only)
        surviving = {
            row["event_type"] for row in conn.execute(
                "SELECT DISTINCT event_type FROM audit_log"
            ).fetchall()
        }
        for event_type in _LATER_EVENTS:
            assert event_type in surviving, (
                f"{event_type} was dropped -- 039's CHECK was sourced from the "
                "wrong migration"
            )
        # And still writable afterwards, which is the runtime half.
        with conn:
            for event_type in _LATER_EVENTS:
                append_audit_event(
                    conn, event_type=event_type, actor_type="system",
                    actor_id="voscus-core", metadata={"after": event_type},
                )
        assert verify_audit_chain(conn).valid is True
    finally:
        conn.close()


@pytest.mark.parametrize("event_type", _NEW_EVENTS)
def test_the_new_event_types_are_rejected_before_and_accepted_after(tmp_path, event_type):
    conn, only, _project = _seed(tmp_path, name=f"{event_type}.db")
    try:
        # Before: the application allowlist is ahead of this database's schema,
        # so the refusal must come from the CHECK constraint itself.
        with pytest.raises(sqlite3.IntegrityError):
            with conn:
                conn.execute(
                    """INSERT INTO audit_log
                       (audit_id, event_type, actor_type, actor_id)
                       VALUES (?, ?, 'admin', 'root')""",
                    (f"pre-{event_type}", event_type),
                )

        apply_migrations(conn, only)

        with conn:
            append_audit_event(
                conn, event_type=event_type, actor_type="admin", actor_id="root",
                metadata={"project_id": "p"},
            )
        assert conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE event_type = ?", (event_type,),
        ).fetchone()[0] == 1
        assert verify_audit_chain(conn).valid is True
    finally:
        conn.close()


def test_a_historical_project_survives_the_migration_untouched(tmp_path):
    """No Project row is rewritten, and absence stays absence.

    The fixture Project has no description -- exactly the shape a Project
    provisioned before the current field contract has. 039 must not backfill it
    with an invented value to satisfy a newer rule.
    """
    conn, only, project = _seed(tmp_path)
    try:
        before = dict(conn.execute(
            "SELECT * FROM projects WHERE project_id = ?", (project.project_id,),
        ).fetchone())
        apply_migrations(conn, only)
        after = dict(conn.execute(
            "SELECT * FROM projects WHERE project_id = ?", (project.project_id,),
        ).fetchone())
        assert after == before
        assert after["description"] is None
        assert after["status"] == ProjectStatus.ACTIVE.value
        loaded = domain_store.load_project(conn, project.project_id)
        assert loaded is not None and loaded.description is None
    finally:
        conn.close()


def test_project_identity_becomes_structurally_immutable(tmp_path):
    conn, only, project = _seed(tmp_path)
    try:
        # Before 039 there is no trigger, so this is a plain successful UPDATE.
        # Proving that is what shows the trigger -- not some pre-existing
        # constraint -- is doing the work afterwards.
        with conn:
            conn.execute(
                "UPDATE projects SET created_by = 'someone-else' WHERE project_id = ?",
                (project.project_id,),
            )
        apply_migrations(conn, only)

        for column, value in (
            ("project_id", "rewritten"), ("schema_version", "9.9"),
            ("created_at", "2000-01-01T00:00:00Z"), ("created_by", "mallory"),
        ):
            with pytest.raises(sqlite3.IntegrityError, match="immutable"):
                with conn:
                    conn.execute(
                        f"UPDATE projects SET {column} = ? WHERE project_id = ?",  # nosec B608
                        (value, project.project_id),
                    )
        # Same-value updates stay a permitted no-op: the comparison is IS NOT,
        # matching every other immutability trigger in this schema.
        with conn:
            conn.execute(
                "UPDATE projects SET created_by = 'someone-else' WHERE project_id = ?",
                (project.project_id,),
            )
    finally:
        conn.close()


def test_the_project_status_trigger_is_forward_only(tmp_path):
    conn, only, project = _seed(tmp_path)
    try:
        apply_migrations(conn, only)
        with conn:
            conn.execute(
                "UPDATE projects SET status = 'archived' WHERE project_id = ?",
                (project.project_id,),
            )
        with pytest.raises(sqlite3.IntegrityError, match="archived project cannot"):
            with conn:
                conn.execute(
                    "UPDATE projects SET status = 'active' WHERE project_id = ?",
                    (project.project_id,),
                )
        # Re-asserting the same value is a permitted no-op.
        with conn:
            conn.execute(
                "UPDATE projects SET status = 'archived' WHERE project_id = ?",
                (project.project_id,),
            )
        assert conn.execute(
            "SELECT status FROM projects WHERE project_id = ?", (project.project_id,),
        ).fetchone()["status"] == "archived"
    finally:
        conn.close()


def test_the_migration_declares_an_atomic_rebuild_mode():
    """The mode is load-bearing: a rebuild needs foreign keys off around it.

    The fail-closed check looks at executable SQL only. Reading the raw text
    would match the file's own comment about not using IF NOT EXISTS, which is
    the kind of assertion that passes for the wrong reason.
    """
    text = (_MIGRATIONS / f"{_THIS}.sql").read_text(encoding="utf-8")
    assert text.startswith("-- voscus:atomic:rebuild")

    statements = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("--")
    )
    rebuild = statements.split("ALTER TABLE audit_log_v39 RENAME")[0]
    assert "IF NOT EXISTS" not in rebuild, "the rebuild itself must fail closed"
    assert "OR IGNORE" not in rebuild
    # Index and trigger recreation AFTER the rename is where IF NOT EXISTS is
    # correct, matching every prior audit_log rebuild.
    assert "CREATE INDEX IF NOT EXISTS" in statements


def test_appending_an_unknown_type_still_fails_after_the_migration(tmp_path):
    conn, only, _project = _seed(tmp_path)
    try:
        apply_migrations(conn, only)
        with pytest.raises(DatabaseError):
            append_audit_event(
                conn, event_type="project_deleted", actor_type="admin", actor_id="root",
            )
    finally:
        conn.close()
