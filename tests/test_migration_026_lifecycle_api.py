"""Migration 026 preserves canonical lifecycle rows while adding API ownership."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from voscus.db import domain_store
from voscus.db.migration_runner import apply_migrations
from voscus.db.store import connect_db
from voscus.domain_model.action import ActorRef
from voscus.domain_model.enums import ActorType
from voscus.domain_model.project import Project
from voscus.domain_model.run import Run
from voscus.domain_model.session import Session


def _insert_session_at_migration_025_schema(conn, session: Session) -> None:
    """Raw INSERT matching the sessions table as of migration 006 (unchanged
    through 025) — this test constructs a specific pre-027 schema snapshot, so
    it cannot use ``domain_store.insert_session``, which targets the CURRENT
    schema (027+ adds failure_code/failure_summary, not present here)."""
    d = session.to_dict()
    conn.execute(
        """INSERT INTO sessions
               (session_id, schema_version, project_id, external_session_id,
                actor_json, source, status, started_at, ended_at,
                metadata_json, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            d["session_id"], d["schema_version"], d["project_id"],
            d["external_session_id"], json.dumps(d["actor"]), d["source"],
            d["status"], d["started_at"], d["ended_at"],
            json.dumps(d["metadata"]), d["created_at"],
        ),
    )


def _insert_run_at_migration_025_schema(conn, run: Run) -> None:
    """Raw INSERT matching the runs table as of migration 006 (unchanged
    through 025) — see ``_insert_session_at_migration_025_schema``."""
    d = run.to_dict()
    conn.execute(
        """INSERT INTO runs
               (run_id, schema_version, project_id, session_id, external_run_id,
                run_type, status, initiated_by, started_at, completed_at,
                failure_code, failure_summary, parent_run_id, retry_of_run_id,
                sequence_number, metadata_json, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            d["run_id"], d["schema_version"], d["project_id"], d["session_id"],
            d["external_run_id"], d["run_type"], d["status"], d["initiated_by"],
            d["started_at"], d["completed_at"], d["failure_code"],
            d["failure_summary"], d["parent_run_id"], d["retry_of_run_id"],
            d["sequence_number"], json.dumps(d["metadata"]), d["created_at"],
            d["updated_at"],
        ),
    )


def test_migration_026_preserves_existing_sessions_and_runs(tmp_path):
    shipped = Path("src/voscus/db/migrations")
    through_025 = tmp_path / "through-025"
    only_026 = tmp_path / "only-026"
    through_025.mkdir()
    only_026.mkdir()
    for path in sorted(shipped.glob("*.sql")):
        if path.name <= "025_execution_leases.sql":
            shutil.copy2(path, through_025 / path.name)
    shutil.copy2(
        shipped / "026_api_session_run_lifecycle.sql",
        only_026 / "026_api_session_run_lifecycle.sql",
    )
    conn = connect_db(str(tmp_path / "lifecycle-upgrade.db"))
    apply_migrations(conn, through_025)
    project = Project(name="existing")
    session = Session(
        project_id=project.project_id,
        actor=ActorRef(actor_type=ActorType.AGENT, actor_id="agent-1"),
        source="test",
    )
    run = Run(
        project_id=project.project_id, session_id=session.session_id,
        run_type="test", initiated_by="agent-1",
    )
    with conn:
        domain_store.insert_project(conn, project)
        _insert_session_at_migration_025_schema(conn, session)
        _insert_run_at_migration_025_schema(conn, run)

    assert apply_migrations(conn, only_026) == ["026_api_session_run_lifecycle"]
    session_row = conn.execute(
        "SELECT session_id, owner_agent_id, project_scope, create_idempotency_key "
        "FROM sessions WHERE session_id = ?", (session.session_id,),
    ).fetchone()
    run_row = conn.execute(
        "SELECT run_id, owner_agent_id, project_scope, objective, summary "
        "FROM runs WHERE run_id = ?", (run.run_id,),
    ).fetchone()
    assert tuple(session_row) == (session.session_id, None, None, None)
    assert tuple(run_row) == (run.run_id, None, None, None, None)
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    assert conn.execute(
        "SELECT COUNT(*) FROM api_project_scopes"
    ).fetchone()[0] == 0
    conn.close()
