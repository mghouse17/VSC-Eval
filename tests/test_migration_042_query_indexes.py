"""Migration 042: readable cursor sort keys, and indexes matching the real queries.

Two guarantees, and the tests that would fail if either were removed.

**A cursor sort key can never be unreadable.** ``NOT NULL`` prevents absence, not
malformed text: ``created_at = 'not-a-time'`` satisfies it and normalizes to
NULL, and ``WHERE normalized < ?`` is then NULL -- false -- so the row is dropped
from every page after the first, silently. History is covered by a preflight and
the future by ``BEFORE INSERT`` guards; both are asserted, because either alone
leaves half the problem open.

**The indexed expression is the queried expression.** SQLite matches expression
indexes structurally, so a one-character difference between this migration's DDL
and ``voscus.db.listing.NORMALIZED_INSTANT`` means the index is never used and
every list query silently degrades to a full scan. The text contract below is the
only thing that catches that; ``EXPLAIN QUERY PLAN`` wording is version-dependent
and deliberately not pinned, though index *usage* is.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from tests.activity_corpus import SORT_KEY_GUARD_TRIGGERS, unguarded_sort_key_writes
from tests.project_provisioning import provision_project
from voscus.db.audit_hash import verify_audit_chain
from voscus.db.listing import NORMALIZED_INSTANT, RISK_BAND_EXPR
from voscus.db.migration_runner import MigrationMode, apply_migrations, read_migration_mode
from voscus.db.store import connect_db, initialize_db

_MIGRATIONS = Path(__file__).resolve().parents[1] / "src" / "voscus" / "db" / "migrations"
_THIS = "042_query_indexes"

_INDEXES = (
    "idx_decisions_session_id",
    "idx_executions_session_id",
    "idx_projects_created",
    "idx_sessions_agent_scoped_started",
    "idx_sessions_project_scoped_started",
    "idx_runs_agent_scoped_created",
    "idx_runs_project_scoped_created",
    "idx_actions_run_scoped_created",
    "idx_actions_project_scoped_created",
    "idx_decisions_action_outcome_risk",
    "idx_executions_scoped_status",
    "idx_escalations_status_created",
    "idx_action_relationships_project_child",
    "idx_action_relationships_project_parent",
)

# Every column migration 042 guards, with the table it lives on.
_SORT_KEYS = (
    ("projects", "created_at"),
    ("sessions", "started_at"),
    ("runs", "created_at"),
    ("actions", "created_at"),
    ("escalations", "created_at"),
)


def _split(tmp_path):
    """Copy the chain into before/ and after/, splitting at this migration."""
    before, after = tmp_path / "before", tmp_path / "after"
    before.mkdir()
    after.mkdir()
    for path in sorted(_MIGRATIONS.glob("*.sql")):
        shutil.copy(path, (after if path.stem == _THIS else before) / path.name)
    return before, after


def _conn_before(tmp_path):
    conn = connect_db(str(tmp_path / "m042.db"))
    before, after = _split(tmp_path)
    apply_migrations(conn, before)
    return conn, after


@pytest.fixture(name="live")
def _live(tmp_path):
    """A fully migrated database with one provisioned Project."""
    conn = connect_db(str(tmp_path / "live.db"))
    initialize_db(conn)
    provision_project(conn, project_key="pk", agent_ids=("agent-1",))
    try:
        yield conn
    finally:
        conn.close()


def _objects(conn, kind):
    return {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type = ?", (kind,),
    )}


# --- shape of the migration --------------------------------------------------

def test_the_migration_declares_an_atomic_mode():
    """Required for every file numbered above 15, and it is what makes the
    preflight abort roll the whole thing back rather than leave it half-applied."""
    sql = (_MIGRATIONS / f"{_THIS}.sql").read_text(encoding="utf-8")

    assert read_migration_mode(sql) is MigrationMode.ATOMIC


def test_the_migration_does_not_rebuild_any_table():
    """Indexes and triggers only; historical rows must keep their bytes."""
    sql = (_MIGRATIONS / f"{_THIS}.sql").read_text(encoding="utf-8").upper()

    assert "ALTER TABLE" not in sql
    assert "DROP TABLE IF EXISTS TEMP." in sql  # the preflight scratch table only
    for forbidden in ("CREATE TABLE PROJECTS", "CREATE TABLE SESSIONS",
                      "CREATE TABLE RUNS", "CREATE TABLE ACTIONS"):
        assert forbidden not in sql


def test_the_guards_do_not_use_if_not_exists():
    """A silently skipped guard fails open; restart safety is the version skip."""
    sql = (_MIGRATIONS / f"{_THIS}.sql").read_text(encoding="utf-8")

    assert "TRIGGER IF NOT EXISTS" not in sql


def test_the_migration_does_not_record_its_own_version():
    """Atomic-mode migrations leave that to the runner."""
    sql = (_MIGRATIONS / f"{_THIS}.sql").read_text(encoding="utf-8").upper()

    assert "INSERT INTO SCHEMA_MIGRATIONS" not in sql


# --- the text contract that keeps indexes usable -----------------------------

@pytest.mark.parametrize("table,column", _SORT_KEYS)
def test_the_migration_uses_the_shared_normalization_verbatim(table, column):
    """The index expression and the query expression must be one string.

    SQLite matches expression indexes structurally. A divergence here does not
    error -- it silently stops the index being used, and every list query becomes
    a full scan with no signal anywhere.
    """
    sql = (_MIGRATIONS / f"{_THIS}.sql").read_text(encoding="utf-8")
    del table  # the expression is per column name, which is what must match

    assert NORMALIZED_INSTANT.format(column=column) in sql


def test_the_migration_uses_the_shared_risk_expression_verbatim():
    """Same contract for the risk band, whitespace-normalized.

    The DDL wraps the expression across lines for readability, so the comparison
    collapses runs of whitespace rather than requiring identical formatting --
    SQLite itself normalizes whitespace when matching expression indexes.
    """
    sql = (_MIGRATIONS / f"{_THIS}.sql").read_text(encoding="utf-8")
    flatten = lambda text: " ".join(text.split())  # noqa: E731

    assert flatten(RISK_BAND_EXPR.format(column="risk_scores_json")) in flatten(sql)


def test_the_migration_indexes_no_raw_timestamp_column_for_ordering():
    """A text index on a mixed-shape column would order by punctuation.

    ``' '`` (0x20) sorts before ``'T'`` (0x54), so a space-form 14:00 would index
    as earlier than an ISO 13:00. Only the normalized expression is indexed.
    """
    sql = (_MIGRATIONS / f"{_THIS}.sql").read_text(encoding="utf-8")

    for bare in ("(created_at)", "(started_at)", "(created_at,", "(started_at,"):
        assert f"ON projects {bare}" not in sql
        assert f"ON sessions {bare}" not in sql


# --- installation ------------------------------------------------------------

def test_the_objects_are_absent_before_and_present_after(tmp_path):
    conn, after = _conn_before(tmp_path)
    try:
        assert _objects(conn, "index") & set(_INDEXES) == set()
        assert _objects(conn, "trigger") & set(SORT_KEY_GUARD_TRIGGERS) == set()

        apply_migrations(conn, after)

        assert set(_INDEXES) <= _objects(conn, "index")
        assert set(SORT_KEY_GUARD_TRIGGERS) <= _objects(conn, "trigger")
    finally:
        conn.close()


def test_reapplying_the_migration_is_a_no_op(tmp_path):
    conn, after = _conn_before(tmp_path)
    try:
        assert apply_migrations(conn, after) == [_THIS]
        assert apply_migrations(conn, after) == []
    finally:
        conn.close()


def test_the_migrated_database_passes_foreign_key_check(live):
    """Asserted here rather than by the runner: only rebuild mode runs it."""
    assert live.execute("PRAGMA foreign_key_check").fetchall() == []


def test_the_audit_chain_survives_the_migration(live):
    assert verify_audit_chain(live).valid


def test_historical_rows_are_byte_identical_across_the_migration(tmp_path):
    """The migration adds no column and rewrites no value."""
    conn, after = _conn_before(tmp_path)
    try:
        provision_project(conn, project_key="pk", agent_ids=("agent-1",))
        before_rows = conn.execute(
            "SELECT * FROM projects ORDER BY project_id",
        ).fetchall()

        apply_migrations(conn, after)

        assert [tuple(r) for r in conn.execute(
            "SELECT * FROM projects ORDER BY project_id",
        ).fetchall()] == [tuple(r) for r in before_rows]
    finally:
        conn.close()


# --- the preflight (history) -------------------------------------------------

def test_a_pre_existing_unreadable_sort_key_blocks_the_migration(tmp_path):
    """Fail closed: refuse to freeze an invariant the data already violates."""
    conn, after = _conn_before(tmp_path)
    try:
        provision_project(conn, project_key="pk", agent_ids=("agent-1",))
        conn.execute(
            """INSERT INTO actions (
                   action_id, timestamp, agent_id, action_type, target_system,
                   target_resource, payload_json, created_at
               ) VALUES ('pre-042', '2020-01-01T00:00:00+00:00', 'agent-1',
                         'file_write', 'fs', '/t', '{}', 'not-a-time')""",
        )
        conn.commit()

        with pytest.raises(Exception):  # noqa: B017 - runner wraps the IntegrityError
            apply_migrations(conn, after)

        # ...and nothing was installed, so the failure is not half-applied.
        assert _objects(conn, "trigger") & set(SORT_KEY_GUARD_TRIGGERS) == set()
        assert _objects(conn, "index") & set(_INDEXES) == set()
    finally:
        conn.close()


def test_a_database_of_valid_mixed_shapes_migrates_cleanly(tmp_path):
    """Both stored shapes are legitimate and must not be mistaken for corruption."""
    conn, after = _conn_before(tmp_path)
    try:
        provision_project(conn, project_key="pk", agent_ids=("agent-1",))
        for index, stored in enumerate((
            "2026-03-01 08:00:00", "2026-03-01T09:30:00+00:00",
            "2026-03-01T15:30:00+05:30", "2026-03-01T13:00:00.250000+00:00",
        )):
            conn.execute(
                """INSERT INTO actions (
                       action_id, timestamp, agent_id, action_type, target_system,
                       target_resource, payload_json, created_at
                   ) VALUES (?, '2020-01-01T00:00:00+00:00', 'agent-1',
                             'file_write', 'fs', '/t', '{}', ?)""",
                (f"mixed-{index}", stored),
            )
        conn.commit()

        assert apply_migrations(conn, after) == [_THIS]
    finally:
        conn.close()


# --- the guards (future) -----------------------------------------------------

@pytest.mark.parametrize("bad", ["not-a-time", "", "2026-13-45T99:99:99Z"])
def test_a_new_unreadable_action_created_at_is_refused(live, bad):
    with pytest.raises(Exception, match="readable time"):
        live.execute(
            """INSERT INTO actions (
                   action_id, timestamp, agent_id, action_type, target_system,
                   target_resource, payload_json, created_at
               ) VALUES ('new-bad', '2020-01-01T00:00:00+00:00', 'agent-1',
                         'file_write', 'fs', '/t', '{}', ?)""",
            (bad,),
        )


@pytest.mark.parametrize("good", [
    "2026-03-01 08:00:00",
    "2026-03-01T09:30:00+00:00",
    "2026-03-01T15:30:00+05:30",
    "2026-03-01T13:00:00.250000+00:00",
])
def test_both_stored_timestamp_shapes_still_insert(live, good):
    """The guard must reject unreadable values, not unfamiliar ones.

    Refusing the legacy space-separated form would break every Phase 1 writer.
    """
    live.execute(
        """INSERT INTO actions (
               action_id, timestamp, agent_id, action_type, target_system,
               target_resource, payload_json, created_at
           ) VALUES (?, '2020-01-01T00:00:00+00:00', 'agent-1',
                     'file_write', 'fs', '/t', '{}', ?)""",
        (f"ok-{good}", good),
    )
    live.commit()

    assert live.execute(
        "SELECT created_at FROM actions WHERE action_id = ?", (f"ok-{good}",),
    ).fetchone()["created_at"] == good


def test_the_default_current_timestamp_still_satisfies_the_guard(live):
    """The column default is the commonest writer; it must not trip its own guard."""
    live.execute(
        """INSERT INTO actions (
               action_id, timestamp, agent_id, action_type, target_system,
               target_resource, payload_json
           ) VALUES ('defaulted', '2020-01-01T00:00:00+00:00', 'agent-1',
                     'file_write', 'fs', '/t', '{}')""",
    )
    live.commit()

    assert live.execute(
        "SELECT created_at FROM actions WHERE action_id = 'defaulted'",
    ).fetchone()["created_at"] is not None


def test_the_guard_can_be_suspended_and_restores_itself(live):
    """The suspension helper must leave the guard exactly as it found it."""
    before = _objects(live, "trigger") & set(SORT_KEY_GUARD_TRIGGERS)

    with unguarded_sort_key_writes(live):
        assert _objects(live, "trigger") & set(SORT_KEY_GUARD_TRIGGERS) == set()

    assert _objects(live, "trigger") & set(SORT_KEY_GUARD_TRIGGERS) == before


# --- query plans -------------------------------------------------------------

def _plan(conn, sql, params=()):
    return " ".join(
        row["detail"] for row in conn.execute(f"EXPLAIN QUERY PLAN {sql}", params)
    )


def _assert_ordered_by_index(conn, sql, params, *, index):
    """The index must serve the filter AND satisfy the ORDER BY.

    Asserting only that the index is *named* in the plan is too weak: SQLite will
    happily use an index for an equality filter and then add a separate sort
    step, which is exactly what happens if the index is built on the raw column
    while the query orders by the normalized expression. The whole point of
    indexing the expression is to remove that sort, so its absence is the real
    assertion. "TEMP B-TREE" is matched rather than the full planner sentence,
    to pin the behaviour without overfitting to SQLite's wording.
    """
    plan = _plan(conn, sql, params)
    assert index in plan, plan
    assert "TEMP B-TREE" not in plan.upper(), (
        f"{index} did not satisfy the ORDER BY; SQLite added a sort step:\n{plan}"
    )


def test_the_scoped_session_listing_is_ordered_by_its_index(live):
    normalized = NORMALIZED_INSTANT.format(column="started_at")

    _assert_ordered_by_index(
        live,
        f"SELECT session_id FROM sessions WHERE project_id = ? AND owner_agent_id = ? "
        f"ORDER BY {normalized} ASC, session_id ASC",
        ("p", "a"),
        index="idx_sessions_agent_scoped_started",
    )


def test_the_operator_session_listing_is_ordered_by_the_project_scoped_index(live):
    """The operator index is not a redundant prefix of the agent one.

    ``owner_agent_id`` sits mid-key in the agent index, so a query that does not
    constrain it cannot use that index for ordering -- which is why both exist.
    """
    normalized = NORMALIZED_INSTANT.format(column="started_at")

    _assert_ordered_by_index(
        live,
        f"SELECT session_id FROM sessions WHERE project_id = ? "
        f"ORDER BY {normalized} ASC, session_id ASC",
        ("p",),
        index="idx_sessions_project_scoped_started",
    )


def test_the_run_listing_is_ordered_by_its_index(live):
    normalized = NORMALIZED_INSTANT.format(column="created_at")

    _assert_ordered_by_index(
        live,
        f"SELECT run_id FROM runs WHERE project_id = ? AND session_id = ? "
        f"ORDER BY {normalized} DESC, run_id DESC",
        ("p", "s"),
        index="idx_runs_project_scoped_created",
    )


def test_the_project_listing_is_ordered_by_its_index(live):
    normalized = NORMALIZED_INSTANT.format(column="created_at")

    _assert_ordered_by_index(
        live,
        f"SELECT project_id FROM projects ORDER BY {normalized} ASC, project_id ASC",
        (),
        index="idx_projects_created",
    )


def test_the_approvals_listing_is_ordered_by_its_index(live):
    normalized = NORMALIZED_INSTANT.format(column="created_at")

    _assert_ordered_by_index(
        live,
        f"SELECT escalation_id FROM escalations WHERE status = ? "
        f"ORDER BY {normalized} DESC, escalation_id DESC",
        ("pending",),
        index="idx_escalations_status_created",
    )


def test_the_agent_run_listing_is_ordered_by_its_index(live):
    normalized = NORMALIZED_INSTANT.format(column="created_at")

    _assert_ordered_by_index(
        live,
        f"SELECT run_id FROM runs WHERE project_id = ? AND owner_agent_id = ? "
        f"ORDER BY {normalized} DESC, run_id DESC",
        ("p", "a"),
        index="idx_runs_agent_scoped_created",
    )


def test_an_optional_filter_after_the_tiebreak_still_avoids_a_sort(live):
    """The whole reason optional columns sit last.

    Adding ``session_id`` and ``status`` must narrow the scan without costing the
    index its ability to satisfy the ORDER BY -- which is precisely what an
    earlier column order got wrong.
    """
    normalized = NORMALIZED_INSTANT.format(column="created_at")

    _assert_ordered_by_index(
        live,
        f"SELECT run_id FROM runs WHERE project_id = ? AND owner_agent_id = ? "
        f"AND session_id = ? AND status = ? "
        f"ORDER BY {normalized} DESC, run_id DESC",
        ("p", "a", "s", "running"),
        index="idx_runs_agent_scoped_created",
    )


def test_the_run_scoped_action_listing_is_ordered_by_its_index(live):
    normalized = NORMALIZED_INSTANT.format(column="created_at")

    _assert_ordered_by_index(
        live,
        f"SELECT action_id FROM actions WHERE project_id = ? AND run_id = ? "
        f"ORDER BY {normalized} DESC, action_id DESC",
        ("p", "r"),
        index="idx_actions_run_scoped_created",
    )


def test_the_project_scoped_action_listing_is_ordered_by_its_index(live):
    normalized = NORMALIZED_INSTANT.format(column="created_at")

    _assert_ordered_by_index(
        live,
        f"SELECT action_id FROM actions WHERE project_id = ? AND agent_id = ? "
        f"AND action_type = ? ORDER BY {normalized} DESC, action_id DESC",
        ("p", "a", "file_write"),
        index="idx_actions_project_scoped_created",
    )


def test_the_session_activity_lookup_no_longer_scans_decisions(live):
    """The regression this migration fixes: session_id was unindexed on decisions."""
    plan = _plan(live, "SELECT created_at FROM decisions WHERE session_id = ?", ("s",))

    assert "idx_decisions_session_id" in plan


def test_the_session_activity_lookup_no_longer_scans_executions(live):
    plan = _plan(live, "SELECT created_at FROM executions WHERE session_id = ?", ("s",))

    assert "idx_executions_session_id" in plan


def test_a_differently_spelled_sort_expression_does_not_use_the_index(live):
    """Why the verbatim text contract exists, demonstrated rather than asserted.

    ``datetime(...)`` is a perfectly sensible normalization and orders correctly
    -- it simply is not the indexed expression, so the planner cannot use the
    index and the query silently becomes a scan.
    """
    plan = _plan(
        live,
        "SELECT session_id FROM sessions WHERE project_id = ? "
        "ORDER BY datetime(started_at) ASC, session_id ASC",
        ("p",),
    )

    assert "idx_sessions_project_scoped_started" not in plan or "TEMP B-TREE" in plan
