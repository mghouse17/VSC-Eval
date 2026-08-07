"""Authenticated persistent Session/Run lifecycle with outer idempotency."""

from __future__ import annotations

import hashlib
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any, Mapping

from voscus.db import domain_store
from voscus.db.operation_ledger import normalize_project_scope
from voscus.db.serialization import dumps_json
from voscus.db.store import append_audit_event
from voscus.db.txn import owned_transaction, transaction_is_owned
from voscus.domain_model.action import ActorRef
from voscus.domain_model.enums import (
    ActorType,
    RunStatus,
    SessionStatus,
    TERMINAL_RUN_STATUSES,
    TERMINAL_SESSION_STATUSES,
)
from voscus.domain_model.project import Project
from voscus.domain_model.run import Run
from voscus.domain_model.session import Session

__all__ = [
    "LifecycleConflictError",
    "LifecycleNotFoundError",
    "LifecycleTransitionError",
    "SessionRunLifecycleService",
]


class LifecycleConflictError(RuntimeError):
    """An outer operation key was reused for materially different intent."""


class LifecycleNotFoundError(RuntimeError):
    """The resource is missing or outside the authenticated ownership scope."""


class LifecycleTransitionError(RuntimeError):
    """A terminal lifecycle transition contradicts persisted state."""


def _fingerprint(kind: str, payload: Mapping[str, Any]) -> str:
    canonical = dumps_json({"kind": kind, **dict(payload)})
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _now() -> datetime:
    return datetime.now(UTC)


@contextmanager
def _immediate_transaction(conn: sqlite3.Connection):
    """Serialize claim-before-create while composing with an existing owner."""
    if transaction_is_owned(conn):
        yield
        return
    with owned_transaction(conn):
        conn.execute("BEGIN IMMEDIATE")
        yield


class SessionRunLifecycleService:
    """Sole writer for agent-owned API Session and Run records."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def start_session(  # pylint: disable=too-many-arguments
        self, *, agent_id: str, project_scope: str | None, agent_name: str,
        metadata: Mapping[str, Any], operation_key: str,
    ) -> tuple[Session, bool]:
        """Create ACTIVE session or replay the matching outer operation key."""
        scope = normalize_project_scope(project_scope)
        fingerprint = _fingerprint(
            "start_session", {"agent_name": agent_name, "metadata": dict(metadata)},
        )
        with _immediate_transaction(self._conn):
            existing = self._conn.execute(
                """SELECT session_id, create_fingerprint FROM sessions
                   WHERE owner_agent_id = ? AND project_scope = ?
                     AND create_idempotency_key = ?""",
                (agent_id, scope, operation_key),
            ).fetchone()
            if existing is not None:
                if existing["create_fingerprint"] != fingerprint:
                    raise LifecycleConflictError("session operation key conflict")
                session = domain_store.load_session(self._conn, existing["session_id"])
                assert session is not None
                return session, False
            project_id = self._project_id(agent_id, scope)
            session = Session(
                project_id=project_id,
                actor=ActorRef(
                    actor_type=ActorType.AGENT, actor_id=agent_id, agent_name=agent_name,
                ),
                source="api", metadata=dict(metadata),
            )
            domain_store.insert_session(self._conn, session)
            self._conn.execute(
                """UPDATE sessions
                   SET owner_agent_id = ?, project_scope = ?,
                       create_idempotency_key = ?, create_fingerprint = ?
                   WHERE session_id = ?""",
                (agent_id, scope, operation_key, fingerprint, session.session_id),
            )
            append_audit_event(
                self._conn, event_type="session_started",
                actor_type="agent", actor_id=agent_id,
                metadata={
                    "session_id": session.session_id, "project_id": project_id,
                    "project_scope": scope, "agent_name": agent_name,
                },
            )
            return session, True

    def get_session(
        self, session_id: str, *, agent_id: str, project_scope: str | None,
    ) -> tuple[Session, str | None]:
        scope = normalize_project_scope(project_scope)
        row = self._owned_session_row(session_id, agent_id, scope)
        session = domain_store.load_session(self._conn, session_id)
        assert session is not None
        return session, row["summary"]

    def complete_session(  # pylint: disable=too-many-arguments,too-many-locals
        self, session_id: str, *, agent_id: str, project_scope: str | None,
        status: SessionStatus, summary: str | None, operation_key: str,
    ) -> tuple[Session, str | None]:
        """Terminally transition a session. Returns (Session, summary).

        ``summary`` is a raw SQL column (not part of the ``Session`` domain
        model), matching how ``runs.summary``/``objective`` are already
        handled — see ``complete_run`` below.
        """
        if status not in TERMINAL_SESSION_STATUSES:
            raise LifecycleTransitionError("session completion status is not terminal")
        scope = normalize_project_scope(project_scope)
        fingerprint = _fingerprint(
            "complete_session", {
                "session_id": session_id, "status": status.value, "summary": summary,
            },
        )
        with _immediate_transaction(self._conn):
            row = self._owned_session_row(session_id, agent_id, scope)
            self._check_completion_key(
                "sessions", "session_id", row, session_id, agent_id, scope,
                operation_key, fingerprint,
            )
            current = SessionStatus(row["status"])
            if current is status:
                session = domain_store.load_session(self._conn, session_id)
                assert session is not None
                return session, row["summary"]
            if current is not SessionStatus.ACTIVE:
                raise LifecycleTransitionError("session is already terminal")
            ended_at = _now().isoformat()
            failure_code = "reported_failed" if status is SessionStatus.FAILED else None
            failure_summary = summary if status is SessionStatus.FAILED else None
            updated = self._conn.execute(
                """UPDATE sessions SET status = ?, ended_at = ?,
                       failure_code = ?, failure_summary = ?, summary = ?,
                       completion_idempotency_key = ?, completion_fingerprint = ?
                   WHERE session_id = ? AND status = 'active'""",
                (
                    status.value, ended_at, failure_code, failure_summary, summary,
                    operation_key, fingerprint, session_id,
                ),
            )
            if updated.rowcount != 1:
                raise LifecycleTransitionError("session state changed")
            append_audit_event(
                self._conn, event_type="session_completed",
                actor_type="agent", actor_id=agent_id,
                metadata={
                    "session_id": session_id, "project_id": row["project_id"],
                    "status": status.value, "summary": summary,
                },
            )
            session = domain_store.load_session(self._conn, session_id)
            assert session is not None
            return session, summary

    def start_run(  # pylint: disable=too-many-arguments
        self, session_id: str, *, agent_id: str, project_scope: str | None,
        objective: str, metadata: Mapping[str, Any], operation_key: str,
    ) -> tuple[Run, bool]:
        scope = normalize_project_scope(project_scope)
        fingerprint = _fingerprint(
            "start_run", {
                "session_id": session_id, "objective": objective,
                "metadata": dict(metadata),
            },
        )
        with _immediate_transaction(self._conn):
            session_row = self._owned_session_row(session_id, agent_id, scope)
            existing = self._conn.execute(
                """SELECT run_id, create_fingerprint FROM runs
                   WHERE owner_agent_id = ? AND project_scope = ?
                     AND create_idempotency_key = ?""",
                (agent_id, scope, operation_key),
            ).fetchone()
            if existing is not None:
                if existing["create_fingerprint"] != fingerprint:
                    raise LifecycleConflictError("run operation key conflict")
                run = domain_store.load_run(self._conn, existing["run_id"])
                assert run is not None
                return run, False
            if SessionStatus(session_row["status"]) is not SessionStatus.ACTIVE:
                raise LifecycleTransitionError("cannot start a run in a terminal session")
            started = _now()
            run = Run(
                project_id=session_row["project_id"], session_id=session_id,
                run_type="agent_task", status=RunStatus.RUNNING,
                initiated_by=agent_id, started_at=started, metadata=dict(metadata),
            )
            domain_store.insert_run(self._conn, run)
            self._conn.execute(
                """UPDATE runs SET owner_agent_id = ?, project_scope = ?, objective = ?,
                       create_idempotency_key = ?, create_fingerprint = ?
                   WHERE run_id = ?""",
                (agent_id, scope, objective, operation_key, fingerprint, run.run_id),
            )
            append_audit_event(
                self._conn, event_type="run_started",
                actor_type="agent", actor_id=agent_id,
                metadata={
                    "run_id": run.run_id, "session_id": session_id,
                    "project_id": session_row["project_id"], "objective": objective,
                },
            )
            return run, True

    def get_run(
        self, run_id: str, *, agent_id: str, project_scope: str | None,
    ) -> tuple[Run, str, str | None]:
        scope = normalize_project_scope(project_scope)
        row = self._owned_run_row(run_id, agent_id, scope)
        run = domain_store.load_run(self._conn, run_id)
        assert run is not None
        return run, row["objective"], row["summary"]

    def resolve_hierarchy(  # pylint: disable=too-many-arguments
        self, *, agent_id: str, project_scope: str | None,
        session_id: str | None, run_id: str | None,
        require_active: bool,
    ) -> tuple[str | None, str | None, str | None]:
        """Authorize and resolve an optional Session/Run decision linkage."""
        if session_id is None and run_id is None:
            return None, None, None
        if session_id is None:
            raise LifecycleTransitionError("run_id requires session_id")
        scope = normalize_project_scope(project_scope)
        session = self._owned_session_row(session_id, agent_id, scope)
        if require_active and SessionStatus(session["status"]) is not SessionStatus.ACTIVE:
            raise LifecycleTransitionError("session is terminal")
        if run_id is not None:
            run = self._owned_run_row(run_id, agent_id, scope)
            if run["session_id"] != session_id:
                raise LifecycleNotFoundError("run not found")
            if require_active and RunStatus(run["status"]) is not RunStatus.RUNNING:
                raise LifecycleTransitionError("run is not running")
        return session["project_id"], session_id, run_id

    def complete_run(  # pylint: disable=too-many-arguments,too-many-locals
        self, run_id: str, *, agent_id: str, project_scope: str | None,
        status: RunStatus, summary: str | None, operation_key: str,
    ) -> tuple[Run, str, str | None]:
        if status not in TERMINAL_RUN_STATUSES:
            raise LifecycleTransitionError("run completion status is not terminal")
        scope = normalize_project_scope(project_scope)
        fingerprint = _fingerprint(
            "complete_run", {
                "run_id": run_id, "status": status.value, "summary": summary,
            },
        )
        with _immediate_transaction(self._conn):
            row = self._owned_run_row(run_id, agent_id, scope)
            self._check_completion_key(
                "runs", "run_id", row, run_id, agent_id, scope,
                operation_key, fingerprint,
            )
            current = RunStatus(row["status"])
            if current is status:
                run = domain_store.load_run(self._conn, run_id)
                assert run is not None
                return run, row["objective"], row["summary"]
            if current in TERMINAL_RUN_STATUSES:
                raise LifecycleTransitionError("run is already terminal")
            now = _now()
            failure_code = "reported_failed" if status is RunStatus.FAILED else None
            failure_summary = summary if status is RunStatus.FAILED else None
            updated = self._conn.execute(
                """UPDATE runs SET status = ?, completed_at = ?, updated_at = ?,
                       failure_code = ?, failure_summary = ?, summary = ?,
                       completion_idempotency_key = ?, completion_fingerprint = ?
                   WHERE run_id = ? AND status IN ('pending', 'running')""",
                (
                    status.value, now.isoformat(), now.isoformat(), failure_code,
                    failure_summary, summary, operation_key, fingerprint, run_id,
                ),
            )
            if updated.rowcount != 1:
                raise LifecycleTransitionError("run state changed")
            append_audit_event(
                self._conn, event_type="run_completed",
                actor_type="agent", actor_id=agent_id,
                metadata={
                    "run_id": run_id, "session_id": row["session_id"],
                    "project_id": row["project_id"], "status": status.value,
                    "summary": summary,
                },
            )
            run = domain_store.load_run(self._conn, run_id)
            assert run is not None
            return run, row["objective"], summary

    def _project_id(self, agent_id: str, scope: str) -> str:
        row = self._conn.execute(
            "SELECT project_id FROM api_project_scopes WHERE agent_id = ? AND project_scope = ?",
            (agent_id, scope),
        ).fetchone()
        if row is not None:
            return row["project_id"]
        project = Project(
            name="Agent API project scope", created_by=agent_id,
            metadata={"project_scope": scope},
        )
        domain_store.insert_project(self._conn, project)
        self._conn.execute(
            """INSERT INTO api_project_scopes (agent_id, project_scope, project_id)
               VALUES (?, ?, ?)""",
            (agent_id, scope, project.project_id),
        )
        return project.project_id

    def _owned_session_row(self, session_id: str, agent_id: str, scope: str):
        row = self._conn.execute(
            """SELECT * FROM sessions WHERE session_id = ?
               AND owner_agent_id = ? AND project_scope = ?""",
            (session_id, agent_id, scope),
        ).fetchone()
        if row is None:
            raise LifecycleNotFoundError("session not found")
        return row

    def _owned_run_row(self, run_id: str, agent_id: str, scope: str):
        row = self._conn.execute(
            """SELECT * FROM runs WHERE run_id = ?
               AND owner_agent_id = ? AND project_scope = ?""",
            (run_id, agent_id, scope),
        ).fetchone()
        if row is None:
            raise LifecycleNotFoundError("run not found")
        return row

    def _check_completion_key(  # pylint: disable=too-many-arguments
        self, table: str, id_column: str, row: sqlite3.Row, resource_id: str,
        agent_id: str, scope: str, operation_key: str, fingerprint: str,
    ) -> None:
        existing = self._conn.execute(
            f"""SELECT {id_column}, completion_fingerprint FROM {table}
                WHERE owner_agent_id = ? AND project_scope = ?
                  AND completion_idempotency_key = ?""",  # nosec B608 - fixed internal names
            (agent_id, scope, operation_key),
        ).fetchone()
        if existing is not None and (
            existing[id_column] != resource_id
            or existing["completion_fingerprint"] != fingerprint
        ):
            raise LifecycleConflictError("completion operation key conflict")
        if row["completion_idempotency_key"] == operation_key and (
            row["completion_fingerprint"] != fingerprint
        ):
            raise LifecycleConflictError("completion operation key conflict")
