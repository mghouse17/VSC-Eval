"""Migration 035 adds the parentage graph and the origin column additively.

Purely additive, so unlike 031/033 there is no preflight to fail: existing rows
survive untouched and standalone Actions keep working exactly as before.
"""

from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path

import pytest

from voscus.db.migration_runner import apply_migrations
from voscus.db.store import connect_db

_MIGRATIONS = Path("src/voscus/db/migrations")
_THIS = "035_action_relationships_and_origin"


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


def _seed(tmp_path: Path, name: str):
    before, only = _split(tmp_path)
    conn = connect_db(str(tmp_path / name))
    apply_migrations(conn, before)
    return conn, only


def _insert_standalone_action(conn, action_id):
    with conn:
        conn.execute(
            """INSERT INTO actions (action_id, timestamp, agent_id, action_type,
                   target_system, target_resource, payload_json)
               VALUES (?, '2026-01-01T00:00:00+00:00', 'agent-1', 'data_read',
                       'fs', '/tmp/x', '{}')""",
            (action_id,),
        )


def test_a_phase_one_standalone_action_survives_untouched(tmp_path):
    conn, only = _seed(tmp_path, "standalone.db")
    try:
        _insert_standalone_action(conn, "legacy")
        before = dict(conn.execute(
            "SELECT * FROM actions WHERE action_id = 'legacy'"
        ).fetchone())

        assert apply_migrations(conn, only) == [_THIS]
        conn.commit()

        after = dict(conn.execute(
            "SELECT * FROM actions WHERE action_id = 'legacy'"
        ).fetchone())
        # Every pre-existing column is byte-identical; only the new one appears.
        assert set(after) - set(before) == {"initiated_by"}
        assert after["initiated_by"] is None
        assert {k: after[k] for k in before} == before
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        conn.close()


def test_the_table_and_column_are_created_with_their_guards(tmp_path):
    conn, only = _seed(tmp_path, "shape.db")
    try:
        apply_migrations(conn, only)
        conn.commit()

        columns = {r["name"] for r in conn.execute("PRAGMA table_info(actions)").fetchall()}
        assert "initiated_by" in columns
        assert "parent_action_id" not in columns, (
            "parentage lives in action_relationships and nowhere else"
        )

        triggers = {
            r["name"] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger' "
                "AND tbl_name = 'action_relationships'"
            ).fetchall()
        }
        assert triggers == {
            "action_relationships_membership_insert",
            "action_relationships_parent_of_is_acyclic",
            "prevent_action_relationships_update",
            "prevent_action_relationships_delete",
        }

        indexes = {
            r["name"] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index' "
                "AND tbl_name = 'action_relationships' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
        assert "uq_action_relationship_parent" in indexes, "one parent per child"
        assert {"idx_action_relationships_from", "idx_action_relationships_to"} <= indexes, (
            "queryable from both directions"
        )
    finally:
        conn.close()


def test_the_origin_column_enforces_the_vocabulary(tmp_path):
    """The CHECK rides on ADD COLUMN — verified supported on this build."""
    conn, only = _seed(tmp_path, "vocab.db")
    try:
        _insert_standalone_action(conn, "a1")
        apply_migrations(conn, only)
        conn.commit()
        with conn:
            conn.execute(
                "UPDATE actions SET initiated_by = 'connector' WHERE action_id = 'a1'"
            )
        with pytest.raises(sqlite3.IntegrityError):
            with conn:
                conn.execute(
                    "UPDATE actions SET initiated_by = 'nonsense' WHERE action_id = 'a1'"
                )
    finally:
        conn.close()


def test_only_parent_of_is_admitted(tmp_path):
    """The other six types need a table rebuild — SQLite cannot widen a CHECK
    in place. Recorded here so nobody plans around a cheaper change."""
    conn, only = _seed(tmp_path, "types.db")
    try:
        apply_migrations(conn, only)
        sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE name = 'action_relationships'"
        ).fetchone()[0]
        assert "relationship_type = 'PARENT_OF'" in sql
        for other in ("RETRY_OF", "REPLACES", "DEPENDS_ON", "DELEGATED_TO",
                      "GENERATED_BY", "CONSUMES_OUTPUT_OF"):
            assert other not in sql
    finally:
        conn.close()


def test_an_empty_database_migrates_cleanly(tmp_path):
    conn, only = _seed(tmp_path, "empty.db")
    try:
        assert apply_migrations(conn, only) == [_THIS]
        conn.commit()
        assert conn.execute("SELECT COUNT(*) FROM action_relationships").fetchone()[0] == 0
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        conn.close()
