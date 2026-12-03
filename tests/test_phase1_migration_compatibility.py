"""A released Phase-1 database survives the whole Phase 2 migration chain.

The question this file answers is *"does a database that was valid at migration
030 survive 031 -> 038?"* -- not *"does today's writer still run against an old
schema?"* Those are different questions, and only the first one is migration
compatibility. So the fixture is built at the 030 schema and every assertion is
made against what 030 could legitimately hold.

Two kinds of evidence, because neither implies the other:

    row survival    IDs, columns and the hash chain are byte-preserved
    read paths      the supported production readers still consume the rows

A surviving row proves persistence compatibility only. A reader that grew a
Phase 2 assumption -- an approval lookup that started joining through
Project/Session, say -- would leave every byte-identity assertion below green
while the historical record became unreadable. That is exactly the regression
this file exists to catch, so both halves are asserted.
"""

from __future__ import annotations

import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tests.approvals_support import ADMIN_KEY, escalating_delete
from tests.factories_domain_model import make_execution
from voscus.app import create_app
from voscus.approvals.detail import compose_approval_detail
from voscus.config import Config
from voscus.db import domain_store
from voscus.db.audit_hash import verify_audit_chain
from voscus.db.migration_runner import apply_migrations, applied_versions
from voscus.db.execution_service import ExecutionService
from voscus.db.lifecycle_service import SessionRunLifecycleService
from voscus.db.project_service import ProjectService
from voscus.db.service import DatabaseService
from voscus.db.store import append_audit_event, connect_db
from voscus.domain_model.action import ActorRef
from voscus.domain_model.enums import ActorType, ExecutionStatus, RunStatus
from voscus.domain_model.project import Project
from voscus.domain_model.run import Run
from voscus.domain_model.session import Session

_MIGRATIONS = Path("src/voscus/db/migrations")

# The Phase 1 release at the branch base contains migrations through 030.
# Chunk A starts at 031, so the upgrade proof must begin from the schema an
# actual deployed Phase 1 database has rather than from the older 025 schema.
_FIRST_PHASE_2 = "031_project_keys_and_grants"

_LINKED_TABLES = (
    "projects", "sessions", "runs",
    "actions", "decisions", "escalations", "executions",
)


class _Phase1Config(Config):
    """Wired for the two Phase 1 HTTP read paths this file exercises.

    The agent key matches ``tests.agent_runtime_support.ACTOR``, because
    ``GET /executions/<id>`` authorizes against the owning Action's agent_id.
    """

    TESTING = True
    VOSCUS_ADMIN_KEY = ADMIN_KEY
    VOSCUS_OPERATOR_KEYS = {ADMIN_KEY: "operator-alice"}
    VOSCUS_AGENT_KEYS = {"key-1": "agent-1"}
    VOSCUS_POLICY_PATH = "policies/examples.yaml"


def _split(tmp_path: Path) -> tuple[Path, Path]:
    """Split the manifest into the Phase 1 chain and everything Phase 2 added."""
    before = tmp_path / "before"
    before.mkdir()
    rest = tmp_path / "rest"
    rest.mkdir()
    for path in sorted(_MIGRATIONS.glob("*.sql")):
        shutil.copy(path, (before if path.stem < _FIRST_PHASE_2 else rest) / path.name)
    return before, rest


def _rows(conn, table: str) -> dict[str, dict]:
    """Every row of a table, keyed by its primary key, as plain dicts."""
    key = {
        "projects": "project_id", "sessions": "session_id", "runs": "run_id",
        "actions": "action_id", "decisions": "decision_id",
        "escalations": "escalation_id", "executions": "execution_id",
        "audit_log": "audit_id",
    }[table]
    return {
        row[key]: dict(row)
        for row in conn.execute(f"SELECT * FROM {table}").fetchall()  # noqa: S608
    }


def _seed_phase1(tmp_path: Path):
    """A representative Phase 1 database, built against the released 030 schema.

    Seeding route per record type, chosen for fidelity to that schema rather
    than for convenience:

    * Project / Session / Run -- the exact columns written by the Phase 1
      lifecycle service. The current service deliberately requires migration
      031, so the fixture names those released columns explicitly.
    * Action / Decision / escalation-approval -- ``DatabaseService`` primitives.
      Inspection confirms these are unchanged by 031-038 for a standalone
      record: ``record_action`` keeps a byte-identical pre-035 INSERT while
      ``initiated_by`` is None, and neither the decision nor the escalation
      writer references a column migration 030 lacks.
    * ``audit_log`` -- always through the real append path. A raw-SQL audit row
      carries no valid ``previous_hash``/``entry_hash``, which would make the
      chain assertion vacuous. Non-negotiable.
    * Execution -- ``domain_store.insert_execution`` against the released
      schema, including the 029/030 guards.
    """
    before, rest = _split(tmp_path)
    conn = connect_db(str(tmp_path / "phase1.db"))
    apply_migrations(conn, before)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    service = DatabaseService(conn)

    project = Project(name="Agent API project scope", created_by="agent-1")
    session = Session(
        project_id=project.project_id,
        actor=ActorRef(
            actor_type=ActorType.AGENT, actor_id="agent-1", agent_name="codex",
        ),
        source="api",
    )
    run = Run(
        project_id=project.project_id, session_id=session.session_id,
        run_type="agent_task", status=RunStatus.RUNNING,
        initiated_by="agent-1", started_at=datetime.now(timezone.utc),
    )
    with conn:
        domain_store.insert_project(conn, project)
        conn.execute(
            "INSERT INTO api_project_scopes (agent_id, project_scope, project_id) "
            "VALUES (?, ?, ?)",
            ("agent-1", "phase-1-project", project.project_id),
        )
        domain_store.insert_session(conn, session)
        conn.execute(
            """UPDATE sessions SET owner_agent_id = ?, project_scope = ?,
                      create_idempotency_key = ?, create_fingerprint = ?
               WHERE session_id = ?""",
            ("agent-1", "phase-1-project", "phase-1-session", "legacy-session-fp",
             session.session_id),
        )
        domain_store.insert_run(conn, run)
        conn.execute(
            """UPDATE runs SET owner_agent_id = ?, project_scope = ?, objective = ?,
                      create_idempotency_key = ?, create_fingerprint = ?
               WHERE run_id = ?""",
            ("agent-1", "phase-1-project", "phase 1 work", "phase-1-run",
             "legacy-run-fp", run.run_id),
        )
    action, evaluation = escalating_delete(workspace)
    action_id, decision_id, approval_id = service.persist_evaluation(
        action, evaluation, "phase-1-request",
    )
    assert approval_id is not None, "the fixture depends on an ESCALATE decision"
    service.resolve_approval(
        approval_id=approval_id, outcome="approved", reason="approved in Phase 1",
        reviewed_by="operator-alice",
    )

    authorized = datetime(2026, 7, 22, 12, 0, tzinfo=timezone.utc)
    execution = make_execution(
        action_id=action_id, decision_id=decision_id, approval_id=approval_id,
        idempotency_key="phase-1-execution",
        status=ExecutionStatus.SUCCEEDED, result_summary="phase 1 side effect",
        authorized_at=authorized,
        started_at=authorized + timedelta(seconds=1),
        completed_at=authorized + timedelta(seconds=5),
    )
    with conn:
        domain_store.insert_execution(conn, execution)
        append_audit_event(
            conn, event_type="execution_recorded", actor_type="agent",
            actor_id="agent-1", action_id=action_id, decision_id=decision_id,
            execution_id=execution.execution_id,
            metadata={"status": ExecutionStatus.SUCCEEDED.value},
        )

    ids = {
        "action_id": action_id, "decision_id": decision_id,
        "approval_id": approval_id, "execution_id": execution.execution_id,
        "project_id": project.project_id, "session_id": session.session_id,
        "run_id": run.run_id,
    }
    snapshot = {table: _rows(conn, table) for table in (*_LINKED_TABLES, "audit_log")}
    return conn, rest, ids, snapshot


def test_a_phase_1_database_survives_the_phase_2_migration_chain(tmp_path):
    """Every Phase 1 record is preserved, and no lifecycle is invented for it."""
    conn, rest, ids, before = _seed_phase1(tmp_path)
    try:
        chain_before = verify_audit_chain(conn)
        assert chain_before.valid is True

        applied = apply_migrations(conn, rest)
        assert applied == sorted(path.stem for path in rest.glob("*.sql"))
        assert applied_versions(conn) == {
            path.stem for path in _MIGRATIONS.glob("*.sql")
        }, "schema_migrations advances to exactly the shipped manifest"

        # Identity and byte-preservation. Every column that existed before the
        # migration holds the same value after it; new columns may appear.
        for table, rows_before in before.items():
            rows_after = _rows(conn, table)
            assert set(rows_after) == set(rows_before), f"{table} ids changed"
            for row_id, row_before in rows_before.items():
                row_after = rows_after[row_id]
                assert {k: row_after[k] for k in row_before} == row_before, (
                    f"{table} row {row_id} was rewritten by the migration chain"
                )

        # The Action stays wholly outside the hierarchy, and so does its Decision.
        for table, column in (("actions", "action_id"), ("decisions", "decision_id")):
            row = conn.execute(
                f"SELECT project_id, session_id, run_id FROM {table} "  # noqa: S608
                f"WHERE {column} = ?",
                (ids["action_id"] if table == "actions" else ids["decision_id"],),
            ).fetchone()
            assert tuple(row) == (None, None, None), f"{table} was auto-upgraded"

        # The existing lifecycle tree survives, while the standalone governance
        # records are not auto-upgraded into it.
        assert conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 1

        # Parentage between the governance records is intact.
        assert conn.execute(
            "SELECT action_id FROM decisions WHERE decision_id = ?",
            (ids["decision_id"],),
        ).fetchone()[0] == ids["action_id"]
        execution = conn.execute(
            "SELECT action_id, decision_id, approval_id FROM executions "
            "WHERE execution_id = ?", (ids["execution_id"],),
        ).fetchone()
        assert tuple(execution) == (
            ids["action_id"], ids["decision_id"], ids["approval_id"],
        )

        chain_after = verify_audit_chain(conn)
        assert chain_after.valid is True
        assert chain_after.checked_count == chain_before.checked_count

        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        conn.close()


# Every column in the schema that holds a durable identifier a Phase 1 caller
# could still be using to correlate its own records. The migration chain must
# carry each of them across byte-for-byte: an id that changes is a reference
# some client already wrote down that no longer resolves.
_IDENTIFIER_COLUMNS = {
    "request ids": [("executions", "request_id")],
    "decision ids": [("decisions", "decision_id"), ("escalations", "decision_id"),
                     ("executions", "decision_id")],
    "execution ids": [("executions", "execution_id")],
    # project_keys is deliberately absent: migration 031 creates that table, so
    # it holds no Phase 1 identifier and cannot be captured before the chain runs.
    "idempotency keys": [("executions", "idempotency_key"),
                         ("sessions", "create_idempotency_key"),
                         ("runs", "create_idempotency_key")],
}


def test_every_class_of_phase_1_identifier_survives_the_migration_chain(tmp_path):
    """The four identifier classes, named rather than merely covered.

    ``test_a_phase_1_database_survives_the_phase_2_migration_chain`` already
    compares whole rows, which subsumes this -- but it would pass just as
    happily against a fixture that happened to contain none of these columns
    populated. Naming them, and refusing to run against nulls, turns "ids are
    preserved" from a property of the fixture into a property of the migration.
    """
    conn, rest, _ids, _before = _seed_phase1(tmp_path)
    try:
        captured: dict[tuple[str, str], list] = {}
        for _label, columns in _IDENTIFIER_COLUMNS.items():
            for table, column in columns:
                rows = conn.execute(
                    f"SELECT {column} FROM {table} ORDER BY rowid"  # noqa: S608
                ).fetchall()
                captured[(table, column)] = [row[0] for row in rows]

        for label, columns in _IDENTIFIER_COLUMNS.items():
            populated = [
                (table, column) for table, column in columns
                if any(value is not None for value in captured[(table, column)])
            ]
            assert populated, (
                f"the Phase 1 fixture carries no {label}; this test would pass "
                f"vacuously. Seed at least one before asserting preservation."
            )

        apply_migrations(conn, rest)

        for (table, column), values in captured.items():
            after = [
                row[0] for row in conn.execute(
                    f"SELECT {column} FROM {table} ORDER BY rowid"  # noqa: S608
                ).fetchall()
            ]
            assert after == values, (
                f"{table}.{column} was rewritten by the migration chain: "
                f"{values} -> {after}"
            )
    finally:
        conn.close()


def test_phase_1_records_are_still_readable_through_their_production_readers(tmp_path):
    """Row survival is not application compatibility; this asserts the latter.

    Each record is re-read through the highest supported non-mutating layer
    Phase 2 deliberately preserved. No new reader is introduced to satisfy this
    -- every one of these already ships.
    """
    conn, rest, ids, _before = _seed_phase1(tmp_path)
    try:
        apply_migrations(conn, rest)

        action = domain_store.load_canonical_action(conn, ids["action_id"])
        assert action is not None
        assert (action.project_id, action.session_id, action.run_id) == (None, None, None)
        assert action.initiated_by is None, (
            "a pre-035 Action has no recorded origin, and reading it must not "
            "invent one or fail closed on the absence"
        )

        decision = domain_store.load_decision(conn, ids["decision_id"])
        assert decision is not None and decision.action_id == ids["action_id"]

        approval = domain_store.load_approval(conn, ids["approval_id"])
        assert approval is not None and approval.decision_id == ids["decision_id"]

        execution = domain_store.load_execution(conn, ids["execution_id"])
        assert execution is not None
        assert execution.status is ExecutionStatus.SUCCEEDED

        service = DatabaseService(conn)
        assert service.verify_audit_chain().valid is True
        assert ExecutionService(conn).get_execution(ids["execution_id"]) is not None
        assert ProjectService(conn).resolve_key_for_agent(
            project_key="phase-1-project", agent_id="agent-1",
        ) == ids["project_id"]
        lifecycle = SessionRunLifecycleService(conn)
        loaded_session, _summary = lifecycle.get_session_for_agent(
            ids["session_id"], agent_id="agent-1", project_scope="phase-1-project",
        )
        loaded_run, objective, _run_summary = lifecycle.get_run_for_agent(
            ids["run_id"], agent_id="agent-1", project_scope="phase-1-project",
        )
        assert loaded_session.session_id == ids["session_id"]
        assert loaded_run.run_id == ids["run_id"]
        assert objective == "phase 1 work"
        # The approval *detail* composer, which is what GET /approvals/<id>
        # serves and the layer most likely to grow a hierarchy join.
        detail = compose_approval_detail(conn, ids["approval_id"])
        assert detail is not None
        assert detail["approval_id"] == ids["approval_id"]
        assert detail["status"] == "approved"
    finally:
        conn.close()


def test_phase_1_records_are_still_readable_over_http(tmp_path):
    """The two preserved Phase 1 read endpoints, against the migrated database."""
    conn, rest, ids, _before = _seed_phase1(tmp_path)
    try:
        apply_migrations(conn, rest)
        conn.commit()
    finally:
        conn.close()

    class _Config(_Phase1Config):  # pylint: disable=too-few-public-methods
        VOSCUS_DB_PATH = str(tmp_path / "phase1.db")

    client = create_app(_Config).test_client()

    approval = client.get(
        f"/approvals/{ids['approval_id']}", headers={"X-Voscus-Admin-Key": ADMIN_KEY},
    )
    assert approval.status_code == 200, approval.get_json()
    assert approval.get_json()["approval_id"] == ids["approval_id"]

    execution = client.get(
        f"/executions/{ids['execution_id']}", headers={"X-Voscus-API-Key": "key-1"},
    )
    assert execution.status_code == 200, execution.get_json()
    body = execution.get_json()
    assert body["execution_id"] == ids["execution_id"]
    assert body["action_id"] == ids["action_id"]

    lifecycle_headers = {
        "X-Voscus-API-Key": "key-1",
        "X-Voscus-Project-ID": "phase-1-project",
    }
    session = client.get(
        f"/sessions/{ids['session_id']}", headers=lifecycle_headers,
    )
    assert session.status_code == 200, session.get_json()
    assert session.get_json()["session_id"] == ids["session_id"]
    run = client.get(f"/runs/{ids['run_id']}", headers=lifecycle_headers)
    assert run.status_code == 200, run.get_json()
    assert run.get_json()["run_id"] == ids["run_id"]


@pytest.mark.parametrize("table", _LINKED_TABLES)
def test_the_phase_1_fixture_actually_carries_each_record_type(tmp_path, table):
    """Guards the fixture itself.

    If a future refactor quietly stopped seeding one of these, the compatibility
    assertions above would keep passing while proving less. A fixture that has
    silently emptied is the failure mode this catches.
    """
    conn, _rest, _ids, _before = _seed_phase1(tmp_path)
    try:
        assert conn.execute(
            f"SELECT COUNT(*) FROM {table}"  # noqa: S608
        ).fetchone()[0] >= 1
    finally:
        conn.close()
