"""Migration 033 preserves history and fails closed on every broken invariant.

Three preflight layers, one per enforcement layer, each with its own named
assertion column so the raised IntegrityError says which invariant broke:

    shape       a row is half-linked
    existence   a fully linked row points at something absent
    membership  every referenced row exists but they are not one tree

The membership preflight is the one that matters most for a real upgrade: a
database carrying old cross-hierarchy corruption would otherwise pass 033, and
the new services could then neither create such a row nor repair it.

Historical rows are never rewritten. A violating database is reported, not
silently fixed, because only an operator knows which parent was intended.
"""

from __future__ import annotations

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
_THIS = "033_hierarchy_invariants"


def _split_migrations(tmp_path: Path) -> tuple[Path, Path]:
    before = tmp_path / "before"
    before.mkdir()
    only = tmp_path / "only"
    only.mkdir()
    for path in sorted(_MIGRATIONS.glob("*.sql")):
        if path.stem < _THIS:
            shutil.copy(path, before / path.name)
    shutil.copy(_MIGRATIONS / f"{_THIS}.sql", only / f"{_THIS}.sql")
    return before, only


def _seed(tmp_path: Path, name: str):
    """A pre-033 database with one Project, Session and Run to point at."""
    before, only = _split_migrations(tmp_path)
    conn = connect_db(str(tmp_path / name))
    apply_migrations(conn, before)
    project = Project(name="p")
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
    return conn, only, project, session, run


def _insert_action(conn, action_id, *, project_id=None, session_id=None, run_id=None):
    """Raw pre-033 insert: no constraints exist yet, so any shape is writable."""
    with conn:
        conn.execute(
            """INSERT INTO actions (action_id, timestamp, agent_id, action_type,
                   target_system, target_resource, payload_json,
                   project_id, session_id, run_id)
               VALUES (?, '2026-01-01T00:00:00+00:00', 'agent-1', 'data_read',
                       'fs', '/tmp/x', '{}', ?, ?, ?)""",
            (action_id, project_id, session_id, run_id),
        )


def _assert_failed_closed(conn, caught, *, column: str):
    """Nothing half-applied, and the message names the invariant."""
    assert column in str(caught.value), caught.value
    assert conn.execute(
        "SELECT COUNT(*) FROM schema_migrations WHERE version = ?", (_THIS,),
    ).fetchone()[0] == 0
    assert conn.execute(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' "
        "AND name = 'actions_hierarchy_is_immutable_once_linked'"
    ).fetchone()[0] == 0


# --- the two legal shapes survive -------------------------------------------


def test_standalone_and_fully_linked_rows_both_survive(tmp_path):
    conn, only, project, session, run = _seed(tmp_path, "ok.db")
    try:
        _insert_action(conn, "standalone")
        _insert_action(
            conn, "linked", project_id=project.project_id,
            session_id=session.session_id, run_id=run.run_id,
        )
        apply_migrations(conn, only)
        conn.commit()
        rows = dict(
            (r["action_id"], (r["project_id"], r["session_id"], r["run_id"]))
            for r in conn.execute(
                "SELECT action_id, project_id, session_id, run_id FROM actions"
            ).fetchall()
        )
        # Byte-identical: Phase 1 standalone rows are not migrated into a
        # synthetic hierarchy, and linked rows keep the parents they had.
        assert rows["standalone"] == (None, None, None)
        assert rows["linked"] == (project.project_id, session.session_id, run.run_id)
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        conn.close()


def test_the_escalate_authorization_triggers_are_restored(tmp_path):
    """033 must drop them to rebuild `decisions` and put them back unchanged.

    They are the Phase 1 single-use ESCALATE guard; losing them in a schema
    migration would silently remove an enforcement boundary.
    """
    conn, only, _project, _session, _run = _seed(tmp_path, "triggers.db")
    try:
        before = {
            r["name"]: r["sql"] for r in conn.execute(
                "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' "
                "AND name LIKE 'executions_escalate%'"
            ).fetchall()
        }
        assert len(before) == 2
        apply_migrations(conn, only)
        conn.commit()
        after = {
            r["name"]: r["sql"] for r in conn.execute(
                "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' "
                "AND name LIKE 'executions_escalate%'"
            ).fetchall()
        }
        assert after == before
    finally:
        conn.close()


# --- preflight 1: shape ------------------------------------------------------


@pytest.mark.parametrize("shape", [
    {"project_id": "P"},
    {"session_id": "S"},
    {"run_id": "R"},
    {"project_id": "P", "session_id": "S"},
    {"project_id": "P", "run_id": "R"},
    {"session_id": "S", "run_id": "R"},
])
def test_every_half_linked_shape_fails_closed(tmp_path, shape):
    conn, only, project, session, run = _seed(tmp_path, "shape.db")
    try:
        real = {"P": project.project_id, "S": session.session_id, "R": run.run_id}
        _insert_action(conn, "partial", **{k: real[v] for k, v in shape.items()})
        with pytest.raises(sqlite3.IntegrityError) as caught:
            apply_migrations(conn, only)
        _assert_failed_closed(
            conn, caught, column="every_action_is_fully_linked_or_unlinked",
        )
    finally:
        conn.close()


# --- preflight 2: existence --------------------------------------------------


def test_a_fully_populated_row_with_a_dangling_session_fails_closed(tmp_path):
    """Shape-valid and existence-invalid: only the second preflight can see it."""
    conn, only, project, _session, run = _seed(tmp_path, "dangling.db")
    try:
        _insert_action(
            conn, "ghost", project_id=project.project_id,
            session_id="no-such-session", run_id=run.run_id,
        )
        with pytest.raises(sqlite3.IntegrityError) as caught:
            apply_migrations(conn, only)
        _assert_failed_closed(conn, caught, column="every_action_hierarchy_id_exists")
    finally:
        conn.close()


# --- preflight 3: membership -------------------------------------------------


def test_a_run_from_another_session_fails_closed(tmp_path):
    """Every id real, every FK satisfiable — only membership is wrong."""
    conn, only, project, session, _run = _seed(tmp_path, "member-run.db")
    try:
        other_session = Session(
            project_id=project.project_id, source="test",
            actor=ActorRef(actor_type=ActorType.AGENT, actor_id="agent-1"),
        )
        other_run = Run(
            project_id=project.project_id, session_id=other_session.session_id,
            run_type="agent_task", status=RunStatus.RUNNING, initiated_by="agent-1",
        )
        with conn:
            domain_store.insert_session(conn, other_session)
            domain_store.insert_run(conn, other_run)
        _insert_action(
            conn, "crossed", project_id=project.project_id,
            session_id=session.session_id, run_id=other_run.run_id,
        )
        with pytest.raises(sqlite3.IntegrityError) as caught:
            apply_migrations(conn, only)
        _assert_failed_closed(conn, caught, column="every_action_hierarchy_is_one_tree")
    finally:
        conn.close()


def test_a_session_from_another_project_fails_closed(tmp_path):
    conn, only, _project, session, run = _seed(tmp_path, "member-project.db")
    try:
        other_project = Project(name="other")
        with conn:
            domain_store.insert_project(conn, other_project)
        _insert_action(
            conn, "crossed", project_id=other_project.project_id,
            session_id=session.session_id, run_id=run.run_id,
        )
        with pytest.raises(sqlite3.IntegrityError) as caught:
            apply_migrations(conn, only)
        _assert_failed_closed(conn, caught, column="every_action_hierarchy_is_one_tree")
    finally:
        conn.close()


def test_a_decision_disagreeing_with_its_action_fails_closed(tmp_path):
    """The Action is authoritative, and 033 refuses to migrate a database in
    which some Decision already says otherwise."""
    conn, only, project, session, run = _seed(tmp_path, "member-decision.db")
    try:
        _insert_action(
            conn, "linked", project_id=project.project_id,
            session_id=session.session_id, run_id=run.run_id,
        )
        other_session = Session(
            project_id=project.project_id, source="test",
            actor=ActorRef(actor_type=ActorType.AGENT, actor_id="agent-1"),
        )
        other_run = Run(
            project_id=project.project_id, session_id=other_session.session_id,
            run_type="agent_task", status=RunStatus.RUNNING, initiated_by="agent-1",
        )
        with conn:
            domain_store.insert_session(conn, other_session)
            domain_store.insert_run(conn, other_run)
            conn.execute(
                """INSERT INTO decisions (decision_id, action_id, decision,
                       triggered_rules_json, risk_scores_json, blast_radius_json,
                       project_id, session_id, run_id)
                   VALUES ('d1', 'linked', 'ALLOW', '[]', '{}', '{}', ?, ?, ?)""",
                (project.project_id, other_session.session_id, other_run.run_id),
            )
        with pytest.raises(sqlite3.IntegrityError) as caught:
            apply_migrations(conn, only)
        assert "every_decision_hierarchy_is_one_tree" in str(caught.value)
        assert conn.execute(
            "SELECT COUNT(*) FROM schema_migrations WHERE version = ?", (_THIS,),
        ).fetchone()[0] == 0
    finally:
        conn.close()


def test_an_empty_database_migrates_cleanly(tmp_path):
    conn, only, _project, _session, _run = _seed(tmp_path, "empty.db")
    try:
        assert apply_migrations(conn, only) == [_THIS]
        conn.commit()
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        conn.close()
