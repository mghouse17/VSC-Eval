"""Migration 031 preserves history and fails closed on scope collisions.

Under the pre-031 model the caller-supplied scope namespace was
**agent-relative**, so one scope string legitimately mapped to several
Projects. A global ``project_key`` cannot represent that, and 031 must refuse
to pick a winner rather than silently resolving it by row order.

This is the common upgrade path, not a rare edge: every agent that ever ran
without the project header got its own auto-created Project under the
``__default__`` sentinel, so any deployment with two or more agents collides
there immediately.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from voscus.db import domain_store
from voscus.db.migration_runner import apply_migrations
from voscus.db.store import connect_db
from voscus.domain_model.project import Project

_MIGRATIONS = Path("src/voscus/db/migrations")
_THIS = "031_project_keys_and_grants"


def _split_migrations(tmp_path: Path) -> tuple[Path, Path]:
    """Everything before 031, and 031 alone — the 026 test's pattern."""
    before = tmp_path / "before"
    before.mkdir()
    only = tmp_path / "only"
    only.mkdir()
    for path in sorted(_MIGRATIONS.glob("*.sql")):
        if path.stem < _THIS:
            shutil.copy(path, before / path.name)
    shutil.copy(_MIGRATIONS / f"{_THIS}.sql", only / f"{_THIS}.sql")
    return before, only


def _seed(tmp_path: Path, name: str, bindings: list[tuple[str, str, str]]):
    """Apply migrations <031 and insert (agent, scope, project-name) bindings."""
    before, only = _split_migrations(tmp_path)
    conn = connect_db(str(tmp_path / name))
    apply_migrations(conn, before)
    projects: dict[str, str] = {}
    for _agent, _scope, project_name in bindings:
        if project_name not in projects:
            project = Project(name=project_name, created_by="legacy")
            domain_store.insert_project(conn, project)
            projects[project_name] = project.project_id
    for agent, scope, project_name in bindings:
        conn.execute(
            "INSERT INTO api_project_scopes (agent_id, project_scope, project_id) "
            "VALUES (?, ?, ?)",
            (agent, scope, projects[project_name]),
        )
    conn.commit()
    return conn, only, projects


def test_collision_on_default_scope_fails_the_migration_closed(tmp_path):
    """Two headerless agents — the case nearly every real deployment has."""
    conn, only, _ = _seed(tmp_path, "collide.db", [
        ("agent-1", "__default__", "auto-a"),
        ("agent-2", "__default__", "auto-b"),
    ])
    try:
        with pytest.raises(Exception) as caught:
            apply_migrations(conn, only)
        # SQLite names the failing CHECK's COLUMN, so the column carries the
        # diagnostic: the message alone says what invariant broke.
        assert "every_project_scope_maps_to_one_project" in str(caught.value)
        # Fail CLOSED: the whole file rolled back, nothing half-applied.
        assert conn.execute(
            "SELECT name FROM sqlite_master WHERE name = 'project_keys'"
        ).fetchone() is None
        assert conn.execute("SELECT COUNT(*) FROM api_project_scopes").fetchone()[0] == 2
    finally:
        conn.close()


def test_collision_on_a_named_scope_also_fails(tmp_path):
    conn, only, _ = _seed(tmp_path, "named.db", [
        ("agent-1", "production", "prod-a"),
        ("agent-2", "production", "prod-b"),
    ])
    try:
        with pytest.raises(Exception):
            apply_migrations(conn, only)
        assert conn.execute(
            "SELECT name FROM sqlite_master WHERE name = 'project_keys'"
        ).fetchone() is None
    finally:
        conn.close()


def test_two_agents_can_share_one_project_only_after_the_migration(tmp_path):
    """The shape 031 exists to enable: one Project, several agents.

    Seeding this state BEFORE 031 is impossible — pre-031
    ``api_project_scopes.project_id`` is UNIQUE, so a second agent could never
    be granted an existing Project. That constraint is precisely what made
    "Project is the shared workspace boundary" untrue, and dropping it is the
    substance of this migration.
    """
    conn, only, projects = _seed(tmp_path, "shared.db", [
        ("agent-1", "shared", "one-project"),
    ])
    try:
        # Pre-031 the second grant is refused outright.
        with pytest.raises(Exception):
            conn.execute(
                "INSERT INTO api_project_scopes (agent_id, project_scope, project_id) "
                "VALUES (?, ?, ?)",
                ("agent-2", "shared", projects["one-project"]),
            )
        conn.rollback()

        apply_migrations(conn, only)
        conn.execute(
            "INSERT INTO api_project_scopes (agent_id, project_scope, project_id) "
            "VALUES (?, ?, ?)",
            ("agent-2", "shared", projects["one-project"]),
        )
        conn.commit()
        keys = conn.execute("SELECT project_key, project_id FROM project_keys").fetchall()
        assert [k["project_key"] for k in keys] == ["shared"]
        assert keys[0]["project_id"] == projects["one-project"]
        agents = [
            r["agent_id"] for r in conn.execute(
                "SELECT agent_id FROM api_project_scopes ORDER BY agent_id"
            ).fetchall()
        ]
        assert agents == ["agent-1", "agent-2"]
    finally:
        conn.close()


def test_clean_history_migrates_and_backfills_every_key(tmp_path):
    conn, only, projects = _seed(tmp_path, "clean.db", [
        ("agent-1", "__default__", "default-project"),
        ("agent-1", "alpha", "alpha-project"),
        ("agent-2", "beta", "beta-project"),
    ])
    try:
        apply_migrations(conn, only)
        conn.commit()
        rows = conn.execute(
            "SELECT project_key, project_id, created_by FROM project_keys "
            "ORDER BY project_key"
        ).fetchall()
        assert [r["project_key"] for r in rows] == ["__default__", "alpha", "beta"]
        # No project_id is rewritten: historical identity is preserved exactly.
        by_key = {r["project_key"]: r["project_id"] for r in rows}
        assert by_key["alpha"] == projects["alpha-project"]
        assert by_key["beta"] == projects["beta-project"]
        assert conn.execute("SELECT COUNT(*) FROM api_project_scopes").fetchone()[0] == 3
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        conn.close()


def test_a_project_may_carry_several_keys_after_migration(tmp_path):
    """D7 cardinality holds at the schema level, not just in the service."""
    conn, only, projects = _seed(tmp_path, "aliases.db", [
        ("agent-1", "canonical", "aliased-project"),
    ])
    try:
        apply_migrations(conn, only)
        conn.execute(
            "INSERT INTO project_keys (project_key, project_id, created_by) VALUES (?,?,?)",
            ("alias", projects["aliased-project"], "operator"),
        )
        conn.commit()
        assert conn.execute(
            "SELECT COUNT(*) FROM project_keys WHERE project_id = ?",
            (projects["aliased-project"],),
        ).fetchone()[0] == 2
    finally:
        conn.close()


def test_empty_history_migrates_cleanly(tmp_path):
    conn, only, _ = _seed(tmp_path, "empty.db", [])
    try:
        applied = apply_migrations(conn, only)
        conn.commit()
        assert applied == [_THIS]
        assert conn.execute("SELECT COUNT(*) FROM project_keys").fetchone()[0] == 0
    finally:
        conn.close()
