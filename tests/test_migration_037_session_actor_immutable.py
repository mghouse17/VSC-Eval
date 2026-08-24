"""Migration 037 makes Session.actor structurally immutable.

docs/phase2-scope.md §3 says a Session has exactly one actor and that the actor
never changes. Before 037 that was held up by convention alone: no code path
wrote ``actor_json`` after insertion, but nothing stopped direct SQL from doing
it, and ``sessions`` already carried a trigger for ``project_id`` (033) while the
actor -- the provenance the whole Session hangs off -- had none.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from voscus.db import domain_store
from voscus.db.migration_runner import apply_migrations
from voscus.db.store import connect_db
from voscus.domain_model.action import ActorRef
from voscus.domain_model.enums import ActorType, RunStatus
from voscus.domain_model.project import Project
from voscus.domain_model.run import Run
from voscus.domain_model.session import Session

_MIGRATIONS = Path("src/voscus/db/migrations")
_THIS = "037_session_actor_immutable"

_MALLORY = json.dumps({"actor_type": "agent", "actor_id": "mallory"})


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


def _seed(tmp_path: Path, name: str = "actor.db"):
    """A pre-037 database with one Project, Session and Run to point at."""
    before, only = _split(tmp_path)
    conn = connect_db(str(tmp_path / name))
    apply_migrations(conn, before)
    project = Project(name="p")
    session = Session(
        project_id=project.project_id, source="test",
        actor=ActorRef(
            actor_type=ActorType.AGENT, actor_id="agent-1", agent_name="codex",
        ),
    )
    run = Run(
        project_id=project.project_id, session_id=session.session_id,
        run_type="agent_task", status=RunStatus.RUNNING, initiated_by="agent-1",
    )
    with conn:
        domain_store.insert_project(conn, project)
        domain_store.insert_session(conn, session)
        domain_store.insert_run(conn, run)
    return conn, only, session


def _session_row(conn, session_id: str) -> dict:
    return dict(
        conn.execute(
            "SELECT * FROM sessions WHERE session_id = ?", (session_id,),
        ).fetchone()
    )


def test_the_migration_applies_and_preserves_existing_sessions(tmp_path):
    conn, only, session = _seed(tmp_path)
    try:
        before = _session_row(conn, session.session_id)

        assert apply_migrations(conn, only) == [_THIS]

        after = _session_row(conn, session.session_id)
        assert after == before, "037 must not rewrite any Session column"
        assert after["actor_json"] == before["actor_json"]
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        conn.close()


def test_the_guard_is_installed_and_is_not_a_same_named_no_op(tmp_path):
    """Presence, not exact-set equality.

    Asserting the full trigger set on ``sessions`` would couple this migration
    test to the absence of future, unrelated Session triggers and fail for
    reasons that have nothing to do with actor immutability. What matters is
    that the guard exists and that it really guards -- a same-named trigger with
    an empty body would pass a name-only check.
    """
    conn, only, _session = _seed(tmp_path)
    try:
        apply_migrations(conn, only)
        triggers = {
            row["name"]: row["sql"]
            for row in conn.execute(
                "SELECT name, sql FROM sqlite_master "
                "WHERE type = 'trigger' AND tbl_name = 'sessions'"
            ).fetchall()
        }
        assert {"sessions_project_is_immutable", "sessions_actor_is_immutable"} <= set(
            triggers
        )
        sql = triggers["sessions_actor_is_immutable"]
        assert "actor_json" in sql
        assert "IS NOT" in sql, (
            "compare with IS NOT so a transition to or from NULL is covered too"
        )
        assert "a session's actor is immutable" in sql.replace("''", "'")
    finally:
        conn.close()


def test_reassigning_an_actor_is_possible_before_the_migration_and_refused_after(
    tmp_path,
):
    """The migration is what closes the hole, not something already closed.

    A guard test that never observes the unguarded behaviour cannot tell a
    working trigger from a schema that happened to refuse the write for an
    unrelated reason.
    """
    conn, only, session = _seed(tmp_path, name="before-and-after.db")
    try:
        original = _session_row(conn, session.session_id)["actor_json"]

        with conn:
            conn.execute(
                "UPDATE sessions SET actor_json = ? WHERE session_id = ?",
                (_MALLORY, session.session_id),
            )
        assert _session_row(conn, session.session_id)["actor_json"] == _MALLORY

        # Put it back, then close the hole.
        with conn:
            conn.execute(
                "UPDATE sessions SET actor_json = ? WHERE session_id = ?",
                (original, session.session_id),
            )
        apply_migrations(conn, only)

        with pytest.raises(sqlite3.IntegrityError) as caught:
            with conn:
                conn.execute(
                    "UPDATE sessions SET actor_json = ? WHERE session_id = ?",
                    (_MALLORY, session.session_id),
                )
        assert "actor is immutable" in str(caught.value)
        assert _session_row(conn, session.session_id)["actor_json"] == original
    finally:
        conn.close()


def test_a_same_value_write_stays_a_permitted_no_op(tmp_path):
    """Consistent with every other immutability trigger in this schema.

    ``sessions_project_is_immutable``, ``runs_hierarchy_is_immutable`` and the
    030 execution guards all compare with ``IS NOT``, so rewriting a column with
    the value it already holds is a no-op rather than an abort. Diverging here
    would make one invariant behave unlike its siblings for no stated reason.
    """
    conn, only, session = _seed(tmp_path, name="no-op.db")
    try:
        apply_migrations(conn, only)
        original = _session_row(conn, session.session_id)["actor_json"]
        with conn:
            conn.execute(
                "UPDATE sessions SET actor_json = ? WHERE session_id = ?",
                (original, session.session_id),
            )
        assert _session_row(conn, session.session_id)["actor_json"] == original
    finally:
        conn.close()


def test_the_guard_does_not_block_the_legitimate_completion_write(tmp_path):
    """complete_session updates status/ended_at/summary and never the actor.

    A trigger that fired on any UPDATE of ``sessions`` would break the one write
    path the lifecycle actually depends on, so this pins that it does not.
    """
    conn, only, session = _seed(tmp_path, name="completion.db")
    try:
        apply_migrations(conn, only)
        before = _session_row(conn, session.session_id)
        with conn:
            conn.execute(
                "UPDATE sessions SET status = 'completed', ended_at = ?, "
                "summary = ? WHERE session_id = ?",
                ("2026-08-21T00:00:00+00:00", "done", session.session_id),
            )
        after = _session_row(conn, session.session_id)
        assert after["status"] == "completed"
        assert after["actor_json"] == before["actor_json"]
    finally:
        conn.close()
