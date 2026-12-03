"""Migration 041: the triggers exist, each one bites, and nothing else moved.

041 adds no column and rebuilds no table -- it installs triggers, which is the
additive shape 037, 038 and 040 already use. The tests below check three things
a trigger migration can get wrong: that it is actually installed, that each
guard refuses the thing it names (rather than being decorative), and that it
leaves historical rows and unrelated subsystems exactly as it found them.

The ``operation_ledger`` assertions are here for a specific reason. Its
timestamps use a different format on purpose -- space-separated, no offset --
and its defaults, touch trigger, formatter and parser all agree on it, including
the queries that order by that column. Converting one piece in isolation would
create a mixed-format ordering bug rather than fix one, so 041 leaves it alone
and these tests pin that.
"""

from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path

import pytest

from tests.project_provisioning import provision_project
from voscus.db.migration_runner import apply_migrations, applied_versions
from voscus.db.store import connect_db, initialize_db

_MIGRATIONS = Path(__file__).resolve().parents[1] / "src" / "voscus" / "db" / "migrations"
_THIS = "041_identity_and_timestamp_invariants"

_TRIGGERS = [
    "sessions_identity_is_immutable",
    "runs_identity_is_immutable",
    "actions_identity_is_immutable",
    "decisions_identity_is_immutable",
    "escalations_identity_is_immutable",
    "escalations_resolved_at_is_write_once",
    "executions_identity_is_immutable",
    "sessions_started_at_is_immutable",
    "runs_started_at_is_immutable",
    "sessions_ended_at_is_write_once",
    "runs_completed_at_is_write_once",
    "sessions_terminal_status_requires_ended_at_insert",
    "sessions_terminal_status_requires_ended_at_update",
    "runs_terminal_status_requires_completed_at_insert",
    "runs_terminal_status_requires_completed_at_update",
    "sessions_ended_at_not_before_started_at",
    "sessions_ended_at_not_before_started_at_insert",
    "runs_completed_at_not_before_started_at",
    "runs_completed_at_not_before_started_at_insert",
]


def _split_migrations(tmp_path):
    """Copy the chain into before/after halves so 041 can be applied on demand."""
    before = tmp_path / "before"
    after = tmp_path / "after"
    before.mkdir()
    after.mkdir()
    for path in sorted(_MIGRATIONS.glob("*.sql")):
        shutil.copy(path, (after if path.stem == _THIS else before) / path.name)
    return before, after


def _conn_before_041(tmp_path):
    before, after = _split_migrations(tmp_path)
    conn = connect_db(str(tmp_path / "m041.db"))
    apply_migrations(conn, before)
    return conn, after


def _triggers(conn) -> set[str]:
    return {
        row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger'"
        ).fetchall()
    }


def test_the_triggers_are_absent_before_and_present_after(tmp_path):
    conn, after = _conn_before_041(tmp_path)
    try:
        assert not (_triggers(conn) & set(_TRIGGERS)), "041 must not be applied yet"
        apply_migrations(conn, after)
        missing = set(_TRIGGERS) - _triggers(conn)
        assert not missing, f"041 did not install: {sorted(missing)}"
        assert _THIS in applied_versions(conn)
    finally:
        conn.close()


def test_applying_the_chain_again_is_a_no_op(tmp_path):
    """Restart safety: a container that boots twice must not re-run 041 and hit
    a duplicate-trigger error."""
    conn, after = _conn_before_041(tmp_path)
    try:
        apply_migrations(conn, after)
        first = _triggers(conn)
        assert apply_migrations(conn, after) == [], "already-applied work must be skipped"
        assert _triggers(conn) == first
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        conn.close()


def test_historical_rows_are_untouched(tmp_path):
    """041 constrains future writes; it rewrites nothing that already exists."""
    conn, after = _conn_before_041(tmp_path)
    try:
        provision_project(conn, project_key="m041", agent_ids=("agent-1",))
        conn.commit()
        before_rows = {
            table: [tuple(row) for row in conn.execute(
                f"SELECT * FROM {table} ORDER BY rowid"  # nosec B608
            )]
            for table in ("projects", "project_keys", "audit_log")
        }
        assert before_rows["projects"], "fixture must not be empty"

        apply_migrations(conn, after)

        for table, rows in before_rows.items():
            assert [tuple(row) for row in conn.execute(
                f"SELECT * FROM {table} ORDER BY rowid"  # nosec B608
            )] == rows, f"{table} was rewritten by migration 041"
    finally:
        conn.close()


@pytest.mark.parametrize(
    "violation,statement",
    [
        (
            "terminal status with no completion time",
            "INSERT INTO runs (run_id, project_id, session_id, run_type, status, "
            "initiated_by, started_at) VALUES ('v1', ?, ?, 'agent_task', 'succeeded', "
            "'agent-1', '2026-01-01T00:00:00+00:00')",
        ),
        (
            "completion recorded before the start",
            "INSERT INTO runs (run_id, project_id, session_id, run_type, status, "
            "initiated_by, started_at, completed_at) VALUES ('v2', ?, ?, 'agent_task', "
            "'succeeded', 'agent-1', '2026-06-01T00:00:00+00:00', "
            "'2020-01-01T00:00:00+00:00')",
        ),
    ],
    ids=["status-without-timestamp", "completion-before-start"],
)
def test_the_preflight_fails_closed_on_a_violating_row(tmp_path, violation, statement):
    """A pre-existing violation is reported, never silently frozen in place."""
    conn, after = _conn_before_041(tmp_path)
    try:
        project_id = provision_project(conn, project_key="m041", agent_ids=("agent-1",))
        session_id = "legacy-session"
        conn.execute(
            "INSERT INTO sessions (session_id, project_id, actor_json, source, status, "
            "started_at) VALUES (?, ?, '{}', 'api', 'active', '2026-01-01T00:00:00+00:00')",
            (session_id, project_id),
        )
        conn.execute(statement, (project_id, session_id))
        conn.commit()

        with pytest.raises(sqlite3.IntegrityError):
            apply_migrations(conn, after)
        assert _THIS not in applied_versions(conn), (
            f"041 must not record itself as applied while {violation} exists"
        )
    finally:
        conn.close()


def test_the_operation_ledger_is_left_exactly_as_it_was(tmp_path):
    """041 deliberately does not touch the ledger.

    Its space-form default and CURRENT_TIMESTAMP touch trigger agree with
    `_format_ts`/`_parse_ts` and with the queries that order by that column.
    Converting any one of them alone would introduce the mixed-format ordering
    defect the arrangement currently avoids.
    """
    conn, after = _conn_before_041(tmp_path)
    try:
        trigger_before = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?",
            ("operation_ledger_touch_updated_at",),
        ).fetchone()
        apply_migrations(conn, after)
        trigger_after = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?",
            ("operation_ledger_touch_updated_at",),
        ).fetchone()
        assert trigger_before is not None and trigger_after is not None
        assert trigger_before[0] == trigger_after[0], (
            "041 must not rewrite the ledger's touch trigger"
        )
        assert "CURRENT_TIMESTAMP" in trigger_after[0]
    finally:
        conn.close()


# --- each guard actually bites ----------------------------------------------

@pytest.fixture(name="live")
def _live(tmp_path):
    conn = connect_db(str(tmp_path / "live.db"))
    initialize_db(conn)
    project_id = provision_project(conn, project_key="m041", agent_ids=("agent-1",))
    conn.execute(
        "INSERT INTO sessions (session_id, project_id, actor_json, source, status, "
        "started_at) VALUES ('s1', ?, '{}', 'api', 'active', '2026-01-01T00:00:00+00:00')",
        (project_id,),
    )
    conn.execute(
        "INSERT INTO runs (run_id, project_id, session_id, run_type, status, "
        "initiated_by, started_at) VALUES ('r1', ?, 's1', 'agent_task', 'running', "
        "'agent-1', '2026-01-01T00:00:00+00:00')",
        (project_id,),
    )
    conn.commit()
    yield conn
    conn.close()


@pytest.mark.parametrize(
    "statement,params,guard",
    [
        ("UPDATE sessions SET session_id = 'other' WHERE session_id = 's1'", (),
         "sessions_identity_is_immutable"),
        ("UPDATE runs SET run_id = 'other' WHERE run_id = 'r1'", (),
         "runs_identity_is_immutable"),
        ("UPDATE sessions SET started_at = '2027-01-01T00:00:00+00:00' "
         "WHERE session_id = 's1'", (), "sessions_started_at_is_immutable"),
        ("UPDATE runs SET started_at = NULL WHERE run_id = 'r1'", (),
         "runs_started_at_is_immutable"),
        ("UPDATE runs SET status = 'succeeded' WHERE run_id = 'r1'", (),
         "runs_terminal_status_requires_completed_at_update"),
        ("UPDATE runs SET status = 'succeeded', completed_at = "
         "'2020-01-01T00:00:00+00:00' WHERE run_id = 'r1'", (),
         "runs_completed_at_not_before_started_at"),
        ("INSERT INTO sessions (session_id, project_id, actor_json, source, status, "
         "started_at) VALUES ('s2', (SELECT project_id FROM projects LIMIT 1), '{}', "
         "'api', 'completed', '2026-01-01T00:00:00+00:00')", (),
         "sessions_terminal_status_requires_ended_at_insert"),
    ],
)
def test_each_guard_refuses_what_it_names(live, statement, params, guard):
    with pytest.raises(sqlite3.IntegrityError):
        with live:
            live.execute(statement, params)


def test_a_legitimate_completion_still_succeeds(live):
    """The guards must not block the transition the lifecycle service performs:
    status and terminal timestamp set together, in one statement, from null."""
    with live:
        live.execute(
            "UPDATE runs SET status = 'succeeded', completed_at = ? WHERE run_id = 'r1'",
            ("2026-06-01T00:00:00+00:00",),
        )
    assert live.execute(
        "SELECT status, completed_at FROM runs WHERE run_id = 'r1'"
    ).fetchone()["status"] == "succeeded"


def test_a_same_value_write_is_still_a_permitted_no_op(live):
    """`IS NOT` rather than `!=`, so re-writing an identical value is allowed --
    matching every other immutability trigger in this schema."""
    with live:
        live.execute(
            "UPDATE runs SET started_at = '2026-01-01T00:00:00+00:00' WHERE run_id = 'r1'"
        )
    assert live.execute(
        "SELECT started_at FROM runs WHERE run_id = 'r1'"
    ).fetchone()[0] == "2026-01-01T00:00:00+00:00"


# --- ordering is guarded on INSERT too, and fails closed on garbage ----------

@pytest.mark.parametrize(
    "table,statement,why",
    [
        (
            "runs",
            "INSERT INTO runs (run_id, project_id, session_id, run_type, status, "
            "initiated_by, started_at, completed_at) VALUES ('ins1', "
            "(SELECT project_id FROM projects LIMIT 1), 's1', 'agent_task', "
            "'succeeded', 'agent-1', '2026-06-01T00:00:00+00:00', "
            "'2020-01-01T00:00:00+00:00')",
            "a Run that completed six years before it started",
        ),
        (
            "sessions",
            "INSERT INTO sessions (session_id, project_id, actor_json, source, status, "
            "started_at, ended_at) VALUES ('ins2', "
            "(SELECT project_id FROM projects LIMIT 1), '{}', 'api', 'completed', "
            "'2026-06-01T00:00:00+00:00', '2020-01-01T00:00:00+00:00')",
            "a Session that ended before it began",
        ),
    ],
)
def test_out_of_order_timestamps_are_refused_on_insert(live, table, statement, why):
    """Guarding only UPDATE left the front door open.

    Both columns are present, so the status/timestamp equivalence trigger is
    satisfied and waves the row through; without an INSERT-side ordering guard
    a single statement lands history that cannot have happened.
    """
    with pytest.raises(sqlite3.IntegrityError, match="at or after"):
        with live:
            live.execute(statement)
    assert live.execute(
        f"SELECT COUNT(*) FROM {table} WHERE {'run_id' if table == 'runs' else 'session_id'} "  # nosec B608
        f"LIKE 'ins%'"
    ).fetchone()[0] == 0, f"{why} must not be stored"


@pytest.mark.parametrize("statement_kind", ["insert", "update"])
def test_an_unreadable_timestamp_is_refused_rather_than_silently_admitted(
    live, statement_kind,
):
    """The fail-open that a bare `<` comparison hides.

    `datetime('not-a-time')` is NULL and `NULL < x` is NULL, which SQLite treats
    as false -- so a comparison-only guard ADMITS an unparseable timestamp
    instead of refusing it. Storing that is how a read model later reports
    nonsense, and it would also defeat every ordering check downstream.
    """
    if statement_kind == "insert":
        statement, params = (
            "INSERT INTO runs (run_id, project_id, session_id, run_type, status, "
            "initiated_by, started_at, completed_at) VALUES ('garbage', "
            "(SELECT project_id FROM projects LIMIT 1), 's1', 'agent_task', "
            "'succeeded', 'agent-1', '2026-01-01T00:00:00+00:00', ?)",
            ("not-a-time",),
        )
    else:
        statement, params = (
            "UPDATE runs SET status = 'succeeded', completed_at = ? WHERE run_id = 'r1'",
            ("not-a-time",),
        )

    with pytest.raises(sqlite3.IntegrityError, match="at or after"):
        with live:
            live.execute(statement, params)
    assert live.execute(
        "SELECT COUNT(*) FROM runs WHERE completed_at = 'not-a-time'"
    ).fetchone()[0] == 0


def test_a_legacy_pending_run_never_acquires_a_start(live):
    """The fourth direction: NULL -> value.

    Migration 041 documents a legacy PENDING Run's absent start as *permanent*,
    which is what makes PENDING having no outgoing edges coherent -- a Run that
    cannot leave PENDING cannot acquire a start. Forward, backward and removed
    were covered; granting one was not, so the documented claim was untested.
    """
    with live:
        live.execute(
            "INSERT INTO runs (run_id, project_id, session_id, run_type, status, "
            "initiated_by) VALUES ('pending-run', "
            "(SELECT project_id FROM projects LIMIT 1), 's1', 'agent_task', "
            "'pending', 'phase-1')"
        )
    assert live.execute(
        "SELECT started_at FROM runs WHERE run_id = 'pending-run'"
    ).fetchone()[0] is None, "precondition: a reserved PENDING Run has no start"

    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        with live:
            live.execute(
                "UPDATE runs SET started_at = ? WHERE run_id = 'pending-run'",
                ("2026-01-01T00:00:00+00:00",),
            )
    assert live.execute(
        "SELECT started_at FROM runs WHERE run_id = 'pending-run'"
    ).fetchone()[0] is None


def test_the_preflight_fails_closed_on_an_unreadable_timestamp(tmp_path):
    """A row SQLite cannot read as a time must block the migration too.

    Otherwise 041 installs an ordering guard over data that already violates it,
    and the violation is frozen rather than reported.
    """
    conn, after = _conn_before_041(tmp_path)
    try:
        project_id = provision_project(conn, project_key="m041", agent_ids=("agent-1",))
        conn.execute(
            "INSERT INTO sessions (session_id, project_id, actor_json, source, status, "
            "started_at) VALUES ('s9', ?, '{}', 'api', 'active', '2026-01-01T00:00:00+00:00')",
            (project_id,),
        )
        conn.execute(
            "INSERT INTO runs (run_id, project_id, session_id, run_type, status, "
            "initiated_by, started_at, completed_at) VALUES ('r9', ?, 's9', 'agent_task', "
            "'succeeded', 'agent-1', '2026-01-01T00:00:00+00:00', 'not-a-time')",
            (project_id,),
        )
        conn.commit()

        with pytest.raises(sqlite3.IntegrityError):
            apply_migrations(conn, after)
        assert _THIS not in applied_versions(conn)
    finally:
        conn.close()
