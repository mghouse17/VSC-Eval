"""Database compatibility tests for the Phase 1 canonical domain model
(Part 6.4 / 7.1 "database compatibility" + 7.2/7.4 exercised against a real
SQLite connection instead of pure in-memory objects).

Uses migrations 006-008 (voscus.db.migrations) and the insert/load
primitives in voscus.db.domain_store, layered on top of Phase 0's existing
DatabaseService — proving the additive schema and the canonical model
interoperate with real persisted Phase 0 data without any change to Phase 0
write paths.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from tests.factories import make_action, make_policy_set
from voscus.db import domain_store as ds
from voscus.db.service import DatabaseService
from voscus.db.store import DatabaseError, connect_db, initialize_db, is_schema_current
from voscus.domain_model.action import ActorRef
from voscus.domain_model.common import (
    ExecutionAuthorizationError,
    RelationshipError,
    compute_request_fingerprint,
)
from voscus.domain_model.enums import ActorType, ExecutionStatus, RunStatus
from voscus.domain_model.execution import Execution
from voscus.domain_model.project import Project
from voscus.domain_model.relationships import (
    assert_execution_authorized,
    validate_approval_matches_decision,
    validate_decision_matches_action,
    validate_run_in_session,
    validate_session_in_project,
)
from voscus.domain_model.run import Run
from voscus.domain_model.session import Session
from voscus.engine.orchestrator import evaluate_action
from voscus.engine.policy_engine import PolicyRule


@pytest.fixture
def conn():
    connection = connect_db(":memory:")
    initialize_db(connection)
    yield connection
    connection.close()


@pytest.fixture
def svc(conn):
    return DatabaseService(conn)


def _make_hierarchy(conn):
    project = Project(name="voscus-core")
    session = Session(project_id=project.project_id, actor=ActorRef(actor_type=ActorType.AGENT, actor_id="agent-1"), source="cli")
    # RUNNING with started_at, matching how SessionRunLifecycleService.start_run
    # actually creates Runs (docs/phase2-scope.md 7). A default PENDING Run here
    # described a state no Phase 2 writer produces, and an Action cannot be
    # linked into one that has not started.
    run = Run(project_id=project.project_id, session_id=session.session_id, run_type="agent_task", initiated_by="agent-1", status=RunStatus.RUNNING, started_at=datetime.now(UTC))
    with conn:
        ds.insert_project(conn, project)
        ds.insert_session(conn, session)
        ds.insert_run(conn, run)
    return project, session, run


# --- Migration / schema shape -----------------------------------------------


def test_fresh_database_migrates_cleanly_and_is_schema_current(conn):
    assert is_schema_current(conn)
    tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert {"projects", "sessions", "runs", "executions"} <= tables


def test_migrations_are_idempotent(conn):
    initialize_db(conn)  # run again
    assert is_schema_current(conn)


def test_no_foreign_key_violations_after_fresh_migration(conn):
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []


# --- Project / Session / Run insert+load round trips ------------------------


def test_project_insert_and_load_round_trip(conn):
    project = Project(name="voscus-core", description="d", settings={"k": "v"})
    with conn:
        ds.insert_project(conn, project)
    loaded = ds.load_project(conn, project.project_id)
    assert loaded.to_dict() == project.to_dict()


def test_session_insert_and_load_round_trip(conn):
    project, session, _run = _make_hierarchy(conn)
    loaded = ds.load_session(conn, session.session_id)
    assert loaded.to_dict() == session.to_dict()


def test_run_insert_and_load_round_trip(conn):
    project, session, run = _make_hierarchy(conn)
    loaded = ds.load_run(conn, run.run_id)
    assert loaded.to_dict() == run.to_dict()


def test_load_missing_project_returns_none(conn):
    assert ds.load_project(conn, "019f8859-f132-7303-bd03-0125bd5fca4a") is None


def test_session_project_fk_violation_rejected(conn):
    import sqlite3

    session = Session(
        project_id="019f8859-f132-7303-bd03-0125bd5fca4a",  # no such project
        actor=ActorRef(actor_type=ActorType.AGENT, actor_id="agent-1"), source="cli",
    )
    with pytest.raises(sqlite3.IntegrityError):
        with conn:
            ds.insert_session(conn, session)


# --- Full evaluate -> persist -> link -> load pipeline -----------------------


def test_action_decision_approval_execution_full_pipeline(conn, svc):
    project, session, run = _make_hierarchy(conn)

    rule = PolicyRule(id="force-escalate", conditions={"action_type": "permission_grant"}, reason="test", description=None)
    policy_set = make_policy_set(require_approval=(rule,))
    action = make_action(action_type="permission_grant")
    result = evaluate_action(action=action, policy_set=policy_set)
    action_id, decision_id, escalation_id = svc.persist_evaluation(action=action, evaluation=result, request_id="req-1")
    assert escalation_id is not None

    with conn:
        ds.link_action_hierarchy(conn, action_id, project_id=project.project_id, session_id=session.session_id, run_id=run.run_id)
        ds.link_decision_hierarchy(conn, decision_id, project_id=project.project_id, session_id=session.session_id, run_id=run.run_id)

    canonical_action = ds.load_canonical_action(conn, action_id)
    decision = ds.load_decision(conn, decision_id)
    approval = ds.load_approval(conn, escalation_id)

    # Relationship checks against REAL persisted+reloaded data.
    validate_session_in_project(session, project_id=project.project_id)
    validate_run_in_session(run, session=session)
    validate_decision_matches_action(decision, action=canonical_action)
    validate_approval_matches_decision(approval, decision=decision)

    # Not yet approved -> execution not authorized.
    with pytest.raises(ExecutionAuthorizationError):
        assert_execution_authorized(decision=decision, approval=approval, now=datetime.now(UTC))

    # Resolve through Phase 0's existing (unmodified) approval path.
    svc.resolve_approval(approval_id=escalation_id, outcome="approved", reason="looks fine", reviewed_by="alice")
    approval_after = ds.load_approval(conn, escalation_id)
    assert approval_after.status.value == "approved"
    assert approval_after.review_outcome == "approved"
    assert approval_after.reviewer == "alice"

    now = datetime.now(UTC)
    assert_execution_authorized(decision=decision, approval=approval_after, now=now)  # no raise

    fingerprint = compute_request_fingerprint(
        operation="create_execution", action_id=action_id, decision_id=decision_id,
        approval_id=escalation_id, project_id=project.project_id,
        session_id=session.session_id, run_id=run.run_id,
        executor_type="connector", executor_id="github-1",
    )
    execution = Execution(
        action_id=action_id, decision_id=decision_id, approval_id=escalation_id,
        project_id=project.project_id, session_id=session.session_id, run_id=run.run_id,
        executor_type="connector", executor_id="github-1", request_id="exec-req-1",
        request_fingerprint=fingerprint, status=ExecutionStatus.SUCCEEDED,
        # Required since migration 029: every new Execution is durably
        # idempotent, so a direct insert must carry a key too.
        idempotency_key="idem-full-pipeline",
        started_at=now, completed_at=now,
    )
    with conn:
        ds.insert_execution(conn, execution)
    loaded_execution = ds.load_execution(conn, execution.execution_id)
    assert loaded_execution.to_dict() == execution.to_dict()


def test_allow_decision_never_creates_an_escalation(conn, svc):
    policy_set = make_policy_set()
    action = make_action()
    result = evaluate_action(action=action, policy_set=policy_set)
    _action_id, _decision_id, escalation_id = svc.persist_evaluation(action=action, evaluation=result, request_id="req-2")
    assert escalation_id is None  # ALLOW -> no Approval; matches authorize_execution's "ALLOW needs no approval" rule


def test_decision_action_relationship_fails_before_linking(conn, svc):
    """Before link_action_hierarchy/link_decision_hierarchy run, Phase 0's
    existing tables have NULL project/session/run columns — the relationship
    validator must catch this rather than silently treating None == None as
    a coincidental match against a real hierarchy."""
    project, session, run = _make_hierarchy(conn)
    policy_set = make_policy_set()
    action = make_action()
    result = evaluate_action(action=action, policy_set=policy_set)
    action_id, decision_id, _escalation_id = svc.persist_evaluation(action=action, evaluation=result, request_id="req-3")

    with conn:
        ds.link_action_hierarchy(conn, action_id, project_id=project.project_id, session_id=session.session_id, run_id=run.run_id)
        # Deliberately do NOT link the decision.

    canonical_action = ds.load_canonical_action(conn, action_id)
    decision = ds.load_decision(conn, decision_id)
    with pytest.raises(RelationshipError):
        validate_decision_matches_action(decision, action=canonical_action)


def test_link_action_hierarchy_rejects_unknown_action_id(conn):
    """An all-NULL call is a standalone no-op, so the unknown-id path needs a
    real triple to reach. Phase 2's two-shapes rule makes the former legal by
    construction rather than an error worth raising."""
    project, session, run = _make_hierarchy(conn)
    with pytest.raises(DatabaseError):
        with conn:
            ds.link_action_hierarchy(
                conn, "no-such-action", project_id=project.project_id,
                session_id=session.session_id, run_id=run.run_id,
            )


def test_link_action_hierarchy_ignores_an_all_null_call(conn):
    """(NULL, NULL, NULL) means standalone: nothing to write, nothing to fail.

    It returns False without touching the row, so a caller that resolved no
    hierarchy does not need to branch before calling."""
    assert ds.link_action_hierarchy(
        conn, "no-such-action", project_id=None, session_id=None, run_id=None,
    ) is False


def test_synthetic_fixture_db_re_migrates_without_data_loss(tmp_path):
    """Migrations 001-009 applied to a persisted DB are idempotent and preserve
    data + audit-chain integrity.

    Uses a clearly-named SYNTHETIC fixture built in tmp_path (seeded with a real
    evaluation) rather than any committed runtime database — runtime DBs are not
    committed. This is the on-disk (not :memory:) migration-integrity guard.
    """
    from voscus.db.audit_hash import verify_audit_chain

    dst = tmp_path / "synthetic_migration_fixture.db"
    connection = connect_db(str(dst))
    initialize_db(connection)
    seed_svc = DatabaseService(connection)
    action = make_action()
    result = evaluate_action(action=action, policy_set=make_policy_set())
    seed_svc.persist_evaluation(action=action, evaluation=result, request_id="seed")

    before = {
        table: connection.execute(f"SELECT COUNT(*) c FROM {table}").fetchone()["c"]
        for table in ("actions", "decisions", "escalations", "audit_log", "executions")
    }
    initialize_db(connection)  # re-run: must be a no-op
    after = {
        table: connection.execute(f"SELECT COUNT(*) c FROM {table}").fetchone()["c"]
        for table in ("actions", "decisions", "escalations", "audit_log", "executions")
    }
    assert before == after
    assert before["actions"] == 1 and before["decisions"] == 1
    assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    assert verify_audit_chain(connection).valid is True
    assert is_schema_current(connection)
    connection.close()
