"""`sequence_number`, `parent_run_id` and `retry_of_run_id` stay reserved.

`docs/phase2-scope.md` §4 declares these three columns schema-reserved and
unpopulated. Until migration 040 that was held up by convention: `start_run`
simply passed none of them, and nothing stopped a repair script or a future
generic writer from creating a Phase 2-era row carrying lineage the contract
says does not exist.

The invariant is scoped to **managed** Runs, and `owner_agent_id` is what
identifies one — `insert_run` never writes that column, so ownership always
arrives by a later UPDATE. Migration 038 already uses the same discriminator, so
these triggers inherit an established test rather than inventing a new notion of
"managed".

What that scoping buys is the compatibility half: a Phase 1 ownerless Run keeps
whatever values it carries. Such a row was *already* outside the agent HTTP
surface — `_owned_run_row` filters on `owner_agent_id` — so "readable" here means
through `domain_store.load_run`, not through `GET /runs/{id}`. That is the
non-disclosure ownership contract, not a gap these triggers introduce.
"""

from __future__ import annotations

import ast
import shutil
import sqlite3
from pathlib import Path

import pytest

from tests.project_provisioning import provision_project
from voscus.db import domain_store
from voscus.db.lifecycle_service import LifecycleNotFoundError, SessionRunLifecycleService
from voscus.db.migration_runner import apply_migrations
from voscus.db.store import connect_db, initialize_db
from voscus.domain_model.enums import RunStatus
from voscus.domain_model.run import Run

RESERVED = ("parent_run_id", "retry_of_run_id", "sequence_number")
_MIGRATIONS = Path("src/voscus/db/migrations")
_THIS = "040_run_reserved_fields"


def _env(tmp_path, name="reserved.db"):
    conn = connect_db(str(tmp_path / name))
    initialize_db(conn)
    provision_project(conn, project_key="reserved", agent_ids=("agent-1",))
    service = SessionRunLifecycleService(conn)
    session, _ = service.start_session(
        agent_id="agent-1", project_scope="reserved", agent_name="codex",
        metadata={}, operation_key="reserved-session",
    )
    conn.commit()
    return conn, service, session


# --- the managed writers ----------------------------------------------------


def test_every_managed_writer_leaves_the_reserved_fields_null(tmp_path):
    conn, service, session = _env(tmp_path)
    try:
        run, _ = service.start_run(
            session.session_id, agent_id="agent-1", project_scope="reserved",
            objective="work", metadata={}, operation_key="managed",
        )
        service.complete_run(
            run.run_id, agent_id="agent-1", project_scope="reserved",
            status=RunStatus.SUCCEEDED, summary="done", operation_key="managed-end",
        )
        conn.commit()

        row = conn.execute(
            "SELECT parent_run_id, retry_of_run_id, sequence_number FROM runs "
            "WHERE run_id = ?", (run.run_id,),
        ).fetchone()
        for field in RESERVED:
            assert row[field] is None, f"{field} must stay reserved"

        loaded = domain_store.load_run(conn, run.run_id)
        assert loaded.parent_run_id is None
        assert loaded.retry_of_run_id is None
        assert loaded.sequence_number is None
    finally:
        conn.close()


def test_the_api_offers_no_way_to_supply_them(tmp_path):
    """No route, SDK method, or request field accepts them.

    Asserted against the route's own allowlist rather than by trying each name,
    so a widened allowlist fails here even if no test happens to send the field.
    """
    source = Path("src/voscus/routes/lifecycle.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    accepted: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "_load":
            for keyword in node.keywords:
                if keyword.arg == "allowed":
                    accepted |= {
                        element.value for element in ast.walk(keyword.value)
                        if isinstance(element, ast.Constant)
                        and isinstance(element.value, str)
                    }
    assert accepted, "could not read the route allowlists"
    for field in RESERVED:
        assert field not in accepted, f"{field} must not be reachable from the API"


# --- migration 040's triggers -----------------------------------------------


def test_a_managed_run_cannot_gain_reserved_values(tmp_path):
    conn, service, session = _env(tmp_path)
    try:
        run, _ = service.start_run(
            session.session_id, agent_id="agent-1", project_scope="reserved",
            objective="work", metadata={}, operation_key="frozen",
        )
        conn.commit()
        for field in RESERVED:
            value = 3 if field == "sequence_number" else run.run_id
            with pytest.raises(sqlite3.IntegrityError, match="reserved lineage fields"):
                with conn:
                    conn.execute(
                        f"UPDATE runs SET {field} = ? WHERE run_id = ?",  # nosec B608
                        (value, run.run_id),
                    )
    finally:
        conn.close()


def test_a_run_carrying_reserved_values_cannot_become_managed(tmp_path):
    """The managed path itself: ownership arrives by UPDATE after insert_run."""
    conn, _service, session = _env(tmp_path)
    try:
        orphan = Run(
            project_id=session.project_id, session_id=session.session_id,
            run_type="agent_task", status=RunStatus.RUNNING, initiated_by="legacy",
            started_at=session.started_at, sequence_number=7,
        )
        with conn:
            domain_store.insert_run(conn, orphan)
        with pytest.raises(sqlite3.IntegrityError, match="become managed"):
            with conn:
                conn.execute(
                    "UPDATE runs SET owner_agent_id = 'agent-1' WHERE run_id = ?",
                    (orphan.run_id,),
                )
    finally:
        conn.close()


def test_a_row_cannot_be_inserted_already_managed_and_populated(tmp_path):
    """The INSERT hole an UPDATE-only guard would leave open.

    `insert_run` does not write `owner_agent_id` today, so this path is not
    reachable through the current code — which is exactly why it needs its own
    trigger rather than an assumption.
    """
    conn, _service, session = _env(tmp_path)
    try:
        with pytest.raises(sqlite3.IntegrityError, match="reserved and must be null"):
            with conn:
                conn.execute(
                    """INSERT INTO runs
                           (run_id, project_id, session_id, run_type, status,
                            initiated_by, started_at, owner_agent_id, sequence_number)
                       VALUES ('direct', ?, ?, 'agent_task', 'running', 'a', ?,
                               'agent-1', 5)""",
                    (session.project_id, session.session_id,
                     session.started_at.isoformat()),
                )
    finally:
        conn.close()


def test_a_same_value_write_on_a_managed_run_stays_a_no_op(tmp_path):
    """`IS NOT`, matching every other immutability trigger in this schema."""
    conn, service, session = _env(tmp_path)
    try:
        run, _ = service.start_run(
            session.session_id, agent_id="agent-1", project_scope="reserved",
            objective="work", metadata={}, operation_key="noop",
        )
        conn.commit()
        with conn:
            conn.execute(
                "UPDATE runs SET sequence_number = NULL WHERE run_id = ?", (run.run_id,),
            )
        assert conn.execute(
            "SELECT sequence_number FROM runs WHERE run_id = ?", (run.run_id,),
        ).fetchone()["sequence_number"] is None
    finally:
        conn.close()


# --- historical compatibility ------------------------------------------------


def test_an_ownerless_historical_run_keeps_its_values_and_stays_loadable(tmp_path):
    """Reserved values survive, and are readable through the domain reader.

    Deliberately NOT through `GET /runs/{id}`: `_owned_run_row` filters on
    `owner_agent_id`, so an ownerless Run has always been invisible to the agent
    surface. Claiming HTTP readability here would misdescribe the contract.
    """
    conn, service, session = _env(tmp_path)
    try:
        historical = Run(
            project_id=session.project_id, session_id=session.session_id,
            run_type="agent_task", status=RunStatus.RUNNING, initiated_by="phase-1",
            started_at=session.started_at,
            parent_run_id=None, retry_of_run_id=None, sequence_number=11,
        )
        with conn:
            domain_store.insert_run(conn, historical)
        conn.commit()

        loaded = domain_store.load_run(conn, historical.run_id)
        assert loaded is not None
        assert loaded.sequence_number == 11, "historical values are never rewritten"

        with pytest.raises(LifecycleNotFoundError):
            service.get_run_for_agent(
                historical.run_id, agent_id="agent-1", project_scope="reserved",
            )
    finally:
        conn.close()


def test_a_managed_run_remains_readable_through_the_agent_owned_service(tmp_path):
    """The other half: an API-owned Run stays readable through the ownership
    predicate, with its reserved fields null.

    The name is deliberately narrow. This Run is created *here* by ``start_run``,
    so it is not a migrated Phase 1 record, and it is read through
    ``get_run_for_agent`` rather than over HTTP -- which is the service-level
    ownership read, the same predicate ``_owned_run_row`` applies. The genuine
    "migrated, then read over HTTP" case lives in
    ``tests/test_phase1_migration_compatibility.py``; duplicating it under a name
    that claimed both properties here made this look like coverage it never was.
    """
    conn, service, session = _env(tmp_path)
    try:
        run, _ = service.start_run(
            session.session_id, agent_id="agent-1", project_scope="reserved",
            objective="work", metadata={}, operation_key="owned",
        )
        conn.commit()
        fetched, objective, _summary = service.get_run_for_agent(
            run.run_id, agent_id="agent-1", project_scope="reserved",
        )
        assert fetched.run_id == run.run_id and objective == "work"
        assert fetched.sequence_number is None
    finally:
        conn.close()


def test_the_migration_fails_closed_on_a_violating_managed_row(tmp_path):
    """A pre-existing violation is reported, not silently frozen by trigger 3."""
    before = tmp_path / "before"
    before.mkdir()
    only = tmp_path / "only"
    only.mkdir()
    for path in sorted(_MIGRATIONS.glob("*.sql")):
        if path.stem < _THIS:
            shutil.copy(path, before / path.name)
    shutil.copy(_MIGRATIONS / f"{_THIS}.sql", only / f"{_THIS}.sql")

    conn = connect_db(str(tmp_path / "violating.db"))
    try:
        apply_migrations(conn, before)
        provision_project(conn, project_key="reserved", agent_ids=("agent-1",))
        service = SessionRunLifecycleService(conn)
        session, _ = service.start_session(
            agent_id="agent-1", project_scope="reserved", agent_name="codex",
            metadata={}, operation_key="pre-session",
        )
        run, _ = service.start_run(
            session.session_id, agent_id="agent-1", project_scope="reserved",
            objective="work", metadata={}, operation_key="pre-run",
        )
        # Legal before 040 -- that is the point.
        with conn:
            conn.execute(
                "UPDATE runs SET sequence_number = 4 WHERE run_id = ?", (run.run_id,),
            )
        conn.commit()

        with pytest.raises(sqlite3.IntegrityError):
            apply_migrations(conn, only)
        assert conn.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' "
            "AND name LIKE 'runs_reserved%'"
        ).fetchone()[0] == 0, "a failed migration must install nothing"
    finally:
        conn.close()


# --- writer census -----------------------------------------------------------


def test_run_state_is_written_only_by_the_lifecycle_service():
    """Bounds every claim above.

    The triggers guard the reserved columns; nothing structural stops a new
    writer from creating Runs elsewhere. When this fails, the new caller needs
    classifying before the change is accepted -- it proves nothing on its own.
    """
    expected_inserts = {"SessionRunLifecycleService.start_run"}
    found: set[str] = set()
    raw_updates: list[str] = []

    def walk(node, stack, path):
        named = isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        if named:
            stack.append(node.name)
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
            if name == "insert_run":
                found.add(".".join(stack) or f"<module:{path.name}>")
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if "UPDATE runs" in node.value and path.name != "lifecycle_service.py":
                raw_updates.append(f"{path}:{'.'.join(stack)}")
        for child in ast.iter_child_nodes(node):
            walk(child, stack, path)
        if named:
            stack.pop()

    for source in sorted(Path("src/voscus").rglob("*.py")):
        if source.name == "domain_store.py":
            continue  # the definition itself
        walk(ast.parse(source.read_text(encoding="utf-8"), filename=str(source)), [], source)

    assert found == expected_inserts, (
        "A new production Run creator appeared; it must keep the reserved fields "
        f"null and commit with its audit evidence. Expected {expected_inserts}, "
        f"found {found}."
    )
    assert not raw_updates, f"Raw 'UPDATE runs' outside the service: {raw_updates}"
