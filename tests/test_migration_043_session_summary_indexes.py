"""Migration 043: the index the per-Session Run questions are answered from.

Two things are asserted, and the second is the one a reviewer cannot eyeball.

**The index installs and is chosen.** Absent before the migration, present
after, and actually picked for the newest-open-Run pick.

**The indexed expression is the queried expression, character for character.**
SQLite matches expression indexes STRUCTURALLY: spelling the sort
``datetime(...)`` in the repository while the index is built on
``strftime(...)`` leaves both artifacts individually correct and the query a
full scan plus a sort. The text contract below is the only thing that catches
that -- ``EXPLAIN QUERY PLAN`` wording is version-dependent and deliberately not
pinned, though index *usage* is.

**Column order is part of the contract, not cosmetics.** An equality column
placed ahead of the sort expression splits the index into one ordered run per
matching value, and "open" is a SET of statuses -- which is exactly the shape
that produced ``USE TEMP B-TREE FOR LAST 2 TERMS OF ORDER BY`` in the first
draft. ``status`` therefore trails the ordering columns, and a test says so.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from tests.project_provisioning import provision_project
from voscus.db.listing import NORMALIZED_INSTANT
from voscus.db.migration_runner import apply_migrations
from voscus.db.store import connect_db, initialize_db

_MIGRATIONS = Path(__file__).resolve().parents[1] / "src" / "voscus" / "db" / "migrations"
_THIS = "043_session_summary_indexes"
_INDEX = "idx_runs_session_active"


def _sql() -> str:
    return (_MIGRATIONS / f"{_THIS}.sql").read_text(encoding="utf-8")


def _flatten(text: str) -> str:
    return " ".join(text.split())


def _split(tmp_path):
    """Copy the chain into before/ and after/, splitting at this migration."""
    before, after = tmp_path / "before", tmp_path / "after"
    before.mkdir()
    after.mkdir()
    for path in sorted(_MIGRATIONS.glob("*.sql")):
        shutil.copy(path, (after if path.stem == _THIS else before) / path.name)
    return before, after


@pytest.fixture(name="live")
def _live(tmp_path):
    conn = connect_db(str(tmp_path / "live.db"))
    initialize_db(conn)
    provision_project(conn, project_key="pk", agent_ids=("agent-1",))
    try:
        yield conn
    finally:
        conn.close()


def _indexes(conn, table="runs"):
    return {
        row["name"] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = ?",
            (table,),
        )
    }


# --- installation ------------------------------------------------------------


def test_the_index_is_absent_before_and_present_after(tmp_path):
    conn = connect_db(str(tmp_path / "m043.db"))
    before, after = _split(tmp_path)
    try:
        apply_migrations(conn, before)
        assert _INDEX not in _indexes(conn)

        apply_migrations(conn, after)

        assert _INDEX in _indexes(conn)
    finally:
        conn.close()


def test_applying_it_twice_is_harmless(tmp_path):
    """Re-running the chain must not fail on an index that already exists."""
    conn = connect_db(str(tmp_path / "twice.db"))
    try:
        initialize_db(conn)
        initialize_db(conn)
        assert _INDEX in _indexes(conn)
    finally:
        conn.close()


def test_the_earlier_session_index_is_kept(live):
    """Prefix-redundant is not the same as unused: the guard still needs it."""
    assert {"idx_runs_session_id", _INDEX} <= _indexes(live)


# --- the text contract -------------------------------------------------------


def test_the_indexed_expression_is_the_queried_expression(live):
    """One character of drift here silently costs every Session listing."""
    stored = live.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?",
        (_INDEX,),
    ).fetchone()["sql"]

    assert _flatten(NORMALIZED_INSTANT.format(column="created_at")) in _flatten(stored)


def test_the_status_column_trails_the_ordering_columns(live):
    """The exact mistake the first draft made, pinned so it cannot return."""
    stored = _flatten(live.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?",
        (_INDEX,),
    ).fetchone()["sql"])
    normalized = _flatten(NORMALIZED_INSTANT.format(column="created_at"))

    assert stored.index(normalized) < stored.index("status"), stored
    assert stored.index("run_id") < stored.index("status"), stored


def test_the_ordering_columns_are_indexed_descending(live):
    """The pick reads newest-first; an ASC index would be walked backwards."""
    stored = _flatten(live.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?",
        (_INDEX,),
    ).fetchone()["sql"])

    assert "DESC" in stored
    assert _flatten("run_id DESC") in stored


def test_no_raw_timestamp_column_is_indexed_for_ordering():
    """A text index on a mixed-shape column would order by punctuation."""
    sql = _sql()

    for bare in ("(created_at)", "(created_at,", "created_at DESC,"):
        assert f"ON runs {bare}" not in sql


def test_the_migration_adds_no_table_or_column():
    """Additive in the narrow sense: an index, and nothing else."""
    sql = _sql().upper()

    assert "ALTER TABLE" not in sql
    assert "CREATE TABLE" not in sql
    assert "DROP INDEX" not in sql


# --- it is actually chosen ---------------------------------------------------


def test_the_planner_uses_it_for_the_newest_open_run_pick(live):
    normalized = NORMALIZED_INSTANT.format(column="created_at")
    pick = f"""SELECT session_id, run_id FROM (
            SELECT session_id, run_id,
                   ROW_NUMBER() OVER (
                       PARTITION BY session_id
                       ORDER BY {normalized} DESC, run_id DESC
                   ) AS pick
              FROM runs
             WHERE session_id IN (?, ?) AND owner_agent_id = ?
               AND status IN (?, ?)
        ) WHERE pick = 1"""

    plan = " ".join(
        row["detail"] for row in live.execute("EXPLAIN QUERY PLAN " + pick, ["x"] * 5)
    )

    assert _INDEX in plan, plan
    assert "TEMP B-TREE" not in plan.upper(), plan
