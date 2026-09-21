"""Multi-record writes commit atomically; reads commit nothing at all.

Chunk C adds no new multi-record writer, so this module is *evidence* rather
than new behaviour: it enumerates the boundaries that already exist and proves
each one actually rolls back, by making a later write fail and asserting the
earlier ones left nothing behind.

That distinction matters. Every one of these paths is wrapped in
``immediate_transaction``, which looks correct by inspection — but "looks
wrapped" and "rolls back" are different claims, and only the second one is worth
anything. A nested ``with conn:`` inside one of these would commit the outer
scope's work on exit (the defect ``voscus.db.txn`` exists to prevent), and no
amount of reading the code makes that visible.

The audit append is the injection point throughout, because it is genuinely
**last** in each sequence. A failure there is the worst case: every durable row
is already written, so if the boundary is broken the entity survives with no
evidence that it was created — precisely the orphaned-state-without-audit
outcome the append-only chain exists to rule out.

The second half asserts the converse for the read paths: a query must not write.
``GET /approvals`` used to sweep expiries on every call, so this is a regression
guard with a specific history, not a hypothetical.
"""

from __future__ import annotations

import sqlite3

import pytest

from tests.activity_corpus import insert_action_at, seed_mixed_timestamp_runs
from tests.project_provisioning import provision_project
from voscus.db import action_relationships, lifecycle_service, project_service
from voscus.db.action_relationships import record_parent_of
from voscus.db.last_activity import last_activity_for
from voscus.db.lifecycle_service import SessionRunLifecycleService
from voscus.db.project_service import ProjectService
from voscus.db.store import connect_db, initialize_db


class _InjectedFailure(RuntimeError):
    """A deliberate fault, distinguishable from any real error."""


def _explode(*_args, **_kwargs):
    raise _InjectedFailure("injected")


@pytest.fixture(name="db")
def _db(tmp_path):
    conn = connect_db(str(tmp_path / "txn.db"))
    initialize_db(conn)
    try:
        yield conn
    finally:
        conn.close()


def _counts(conn) -> dict[str, int]:
    """Row counts for every table a boundary below touches."""
    tables = (
        "projects", "project_keys", "api_project_scopes", "sessions", "runs",
        "actions", "action_relationships", "audit_log",
    )
    return {
        table: conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
        for table in tables
    }


# --- relationship creation: edge + audit -------------------------------------

def test_a_failed_audit_append_rolls_back_the_relationship(db, monkeypatch):
    """The edge and its evidence commit together or not at all.

    A relationship can be asserted long after both Actions exist, so it has no
    position in the canonical ordering unless its own event records one. An edge
    that survived a failed append would be a causal claim with no provenance.
    """
    project_id = provision_project(db, project_key="pk", agent_ids=("agent-1",))
    corpus = seed_mixed_timestamp_runs(db, project_key="pk")
    parent, child = corpus[0], corpus[1]
    for label, entry in (("parent", parent), ("child", child)):
        insert_action_at(
            db, action_id=f"rel-{label}", created_at="2099-04-01 00:00:00",
            project_id=project_id, session_id=entry.session_id, run_id=entry.run_id,
        )
    db.commit()
    before = _counts(db)

    monkeypatch.setattr(action_relationships, "append_audit_event", _explode)
    with pytest.raises(_InjectedFailure):
        record_parent_of(
            db, parent_id="rel-parent", child_id="rel-child",
            project_id=project_id, created_by="test",
        )

    assert _counts(db) == before
    assert db.execute(
        "SELECT COUNT(*) AS n FROM action_relationships WHERE to_action_id = ?",
        ("rel-child",),
    ).fetchone()["n"] == 0


# --- project creation: project + key + audit + grants ------------------------

def test_a_failed_audit_append_rolls_back_the_whole_project(db, monkeypatch):
    """Four writes, one boundary: the Project, its key binding, and its grants."""
    before = _counts(db)

    monkeypatch.setattr(project_service, "append_audit_event", _explode)
    with pytest.raises(_InjectedFailure):
        ProjectService(db).create_project(
            project_key="doomed", name="Doomed", owner="operator-1",
            grant_agent_ids=("agent-1",), operation_key="op-1",
        )

    assert _counts(db) == before


def test_a_project_key_is_not_left_bound_to_a_rolled_back_project(db, monkeypatch):
    """The specific corruption: a key pointing at a Project that never committed.

    A surviving binding would make the key permanently unusable -- rebinding is
    refused by design -- so the failure would be unrecoverable without manual
    surgery.
    """
    monkeypatch.setattr(project_service, "append_audit_event", _explode)
    with pytest.raises(_InjectedFailure):
        ProjectService(db).create_project(
            project_key="doomed", name="Doomed", owner="operator-1",
            operation_key="op-1",
        )
    monkeypatch.undo()

    # The same key must still be claimable, which it would not be if the binding
    # had survived.
    project, created = ProjectService(db).create_project(
        project_key="doomed", name="Retried", owner="operator-1",
        operation_key="op-2",
    )
    assert created is True
    assert project.name == "Retried"


# --- session and run creation: row + ownership + audit -----------------------

def test_a_failed_audit_append_rolls_back_the_session(db, monkeypatch):
    provision_project(db, project_key="pk", agent_ids=("agent-1",))
    before = _counts(db)

    monkeypatch.setattr(lifecycle_service, "append_audit_event", _explode)
    with pytest.raises(_InjectedFailure):
        SessionRunLifecycleService(db).start_session(
            agent_id="agent-1", project_scope="pk", agent_name="a",
            metadata={}, operation_key="s-doomed",
        )

    assert _counts(db) == before


def test_a_rolled_back_session_does_not_consume_its_idempotency_key(db, monkeypatch):
    """A key burned by a failed attempt would make the retry a false replay.

    The caller would be handed "already done" for work that never happened.
    """
    provision_project(db, project_key="pk", agent_ids=("agent-1",))
    service = SessionRunLifecycleService(db)

    monkeypatch.setattr(lifecycle_service, "append_audit_event", _explode)
    with pytest.raises(_InjectedFailure):
        service.start_session(
            agent_id="agent-1", project_scope="pk", agent_name="a",
            metadata={}, operation_key="s-retry",
        )
    monkeypatch.undo()

    session, created = service.start_session(
        agent_id="agent-1", project_scope="pk", agent_name="a",
        metadata={}, operation_key="s-retry",
    )
    assert created is True, "the retry replayed a session that was never committed"
    assert session.session_id


def test_a_failed_audit_append_rolls_back_the_run(db, monkeypatch):
    provision_project(db, project_key="pk", agent_ids=("agent-1",))
    service = SessionRunLifecycleService(db)
    session, _ = service.start_session(
        agent_id="agent-1", project_scope="pk", agent_name="a",
        metadata={}, operation_key="s-ok",
    )
    before = _counts(db)

    monkeypatch.setattr(lifecycle_service, "append_audit_event", _explode)
    with pytest.raises(_InjectedFailure):
        service.start_run(
            session.session_id, agent_id="agent-1", project_scope="pk",
            objective="doomed", metadata={}, operation_key="r-doomed",
        )

    assert _counts(db) == before


def test_a_failed_audit_append_rolls_back_a_run_completion(db, monkeypatch):
    """A terminal transition writes status, the terminal timestamp, and evidence.

    Half of that landing would leave a Run whose status and completion time
    disagree -- exactly what migration 041 refuses on a single statement, and
    what a broken boundary could still produce across several.
    """
    from voscus.domain_model.enums import RunStatus  # noqa: PLC0415

    provision_project(db, project_key="pk", agent_ids=("agent-1",))
    service = SessionRunLifecycleService(db)
    session, _ = service.start_session(
        agent_id="agent-1", project_scope="pk", agent_name="a",
        metadata={}, operation_key="s-c",
    )
    run, _ = service.start_run(
        session.session_id, agent_id="agent-1", project_scope="pk",
        objective="work", metadata={}, operation_key="r-c",
    )
    before = dict(db.execute(
        "SELECT status, completed_at FROM runs WHERE run_id = ?", (run.run_id,),
    ).fetchone())

    monkeypatch.setattr(lifecycle_service, "append_audit_event", _explode)
    with pytest.raises(_InjectedFailure):
        service.complete_run(
            run.run_id, agent_id="agent-1", project_scope="pk",
            status=RunStatus.SUCCEEDED, summary="done", operation_key="rc-doomed",
        )

    assert dict(db.execute(
        "SELECT status, completed_at FROM runs WHERE run_id = ?", (run.run_id,),
    ).fetchone()) == before


# --- reads write nothing ------------------------------------------------------

def test_deriving_activity_writes_nothing(db):
    provision_project(db, project_key="pk", agent_ids=("agent-1",))
    corpus = seed_mixed_timestamp_runs(db, project_key="pk")
    before = _counts(db)

    last_activity_for(
        db, scope="session_id", scope_ids=[entry.session_id for entry in corpus],
    )
    last_activity_for(
        db, scope="run_id", scope_ids=[entry.run_id for entry in corpus],
    )

    assert _counts(db) == before


def test_an_agent_read_writes_nothing(db):
    provision_project(db, project_key="pk", agent_ids=("agent-1",))
    service = SessionRunLifecycleService(db)
    session, _ = service.start_session(
        agent_id="agent-1", project_scope="pk", agent_name="a",
        metadata={}, operation_key="s-read",
    )
    run, _ = service.start_run(
        session.session_id, agent_id="agent-1", project_scope="pk",
        objective="work", metadata={}, operation_key="r-read",
    )
    before = _counts(db)

    service.get_session_for_agent(session.session_id, agent_id="agent-1", project_scope="pk")
    service.get_run_for_agent(run.run_id, agent_id="agent-1", project_scope="pk")
    service.last_activity_for_session(session.session_id)
    service.last_activity_for_run(run.run_id)

    assert _counts(db) == before


def test_a_read_does_not_advance_a_terminal_runs_timestamps(db):
    """Reading finished history must not make it look recently touched."""
    from voscus.domain_model.enums import RunStatus  # noqa: PLC0415

    provision_project(db, project_key="pk", agent_ids=("agent-1",))
    service = SessionRunLifecycleService(db)
    session, _ = service.start_session(
        agent_id="agent-1", project_scope="pk", agent_name="a",
        metadata={}, operation_key="s-t",
    )
    run, _ = service.start_run(
        session.session_id, agent_id="agent-1", project_scope="pk",
        objective="work", metadata={}, operation_key="r-t",
    )
    service.complete_run(
        run.run_id, agent_id="agent-1", project_scope="pk",
        status=RunStatus.SUCCEEDED, summary="done", operation_key="rc-t",
    )
    stored = dict(db.execute(
        "SELECT started_at, completed_at, updated_at, status FROM runs WHERE run_id = ?",
        (run.run_id,),
    ).fetchone())
    activity = service.last_activity_for_run(run.run_id)

    for _ in range(3):
        service.get_run_for_agent(run.run_id, agent_id="agent-1", project_scope="pk")

    assert dict(db.execute(
        "SELECT started_at, completed_at, updated_at, status FROM runs WHERE run_id = ?",
        (run.run_id,),
    ).fetchone()) == stored
    assert service.last_activity_for_run(run.run_id) == activity


# --- the boundary composes ----------------------------------------------------

def test_an_outer_scope_makes_several_writers_commit_together(db, monkeypatch):
    """Two services, one transaction: the composition ``txn.py`` exists for.

    Each writer wraps its own work, so on its own each commits independently.
    Inside an owned scope they must defer -- and a failure after the first must
    undo it.
    """
    from voscus.db.txn import owned_transaction  # noqa: PLC0415

    provision_project(db, project_key="pk", agent_ids=("agent-1",))
    service = SessionRunLifecycleService(db)
    before = _counts(db)

    with pytest.raises(_InjectedFailure):
        with owned_transaction(db):
            service.start_session(
                agent_id="agent-1", project_scope="pk", agent_name="a",
                metadata={}, operation_key="s-outer",
            )
            # The first write committed nothing yet; this failure must undo it.
            raise _InjectedFailure("after the first write")

    assert _counts(db) == before


def test_a_nested_scope_does_not_commit_the_outer_one(db):
    """The exact defect ``voscus.db.txn`` was written to prevent.

    ``sqlite3``'s connection context manager commits on exit, so a nested
    ``with conn:`` would commit the outer scope's work too -- silently turning
    one intended transaction into several.
    """
    from voscus.db.txn import owned_transaction, unit_of_work  # noqa: PLC0415

    provision_project(db, project_key="pk", agent_ids=("agent-1",))
    service = SessionRunLifecycleService(db)
    before = _counts(db)

    try:
        with owned_transaction(db):
            with unit_of_work(db):
                service.start_session(
                    agent_id="agent-1", project_scope="pk", agent_name="a",
                    metadata={}, operation_key="s-nested",
                )
            raise _InjectedFailure("after the inner scope exited")
    except _InjectedFailure:
        pass

    assert _counts(db) == before, "the inner scope committed the outer scope's work"


def test_a_rolled_back_write_leaves_the_audit_chain_valid(db, monkeypatch):
    """A partial write must not strand a hash-chain entry."""
    from voscus.db.audit_hash import verify_audit_chain  # noqa: PLC0415

    provision_project(db, project_key="pk", agent_ids=("agent-1",))
    service = SessionRunLifecycleService(db)

    monkeypatch.setattr(lifecycle_service, "append_audit_event", _explode)
    with pytest.raises(_InjectedFailure):
        service.start_session(
            agent_id="agent-1", project_scope="pk", agent_name="a",
            metadata={}, operation_key="s-chain",
        )
    monkeypatch.undo()

    assert verify_audit_chain(db).valid


def test_an_unrelated_connection_is_not_deferred_by_an_owned_scope(db, tmp_path):
    """Two connections are two transactions; only the claimed one may defer.

    The first version of ``txn.py`` tracked ownership as a single boolean, so a
    write on a DIFFERENT connection saw "owned", skipped its commit, and was
    silently dropped when its scope exited -- while the owner's commit never
    covered it, because it is a different transaction.

    The write below goes through ``ProjectService``, which wraps itself in
    ``immediate_transaction``. That matters: a test helper that calls
    ``conn.commit()`` itself bypasses the deferral logic completely and would
    pass whether or not ownership is tracked per connection.
    """
    from voscus.db.txn import owned_transaction  # noqa: PLC0415

    other = connect_db(str(tmp_path / "other.db"))
    initialize_db(other)
    try:
        with owned_transaction(db):
            ProjectService(other).create_project(
                project_key="elsewhere", name="Elsewhere",
                owner="operator-1", operation_key="op-other",
            )

        # Read through a THIRD connection, so the assertion cannot be satisfied
        # by an uncommitted write still visible on its own connection.
        verifier = connect_db(str(tmp_path / "other.db"))
        try:
            assert verifier.execute(
                "SELECT COUNT(*) AS n FROM projects",
            ).fetchone()["n"] == 1, "the write was dropped when its scope exited"
        finally:
            verifier.close()
    finally:
        other.close()
