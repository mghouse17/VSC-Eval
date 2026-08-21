"""Authenticated persistent Session/Run lifecycle with outer idempotency."""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import UTC, datetime
from typing import Any, Mapping

from voscus.db import domain_store
from voscus.db.operation_ledger import normalize_project_scope
from voscus.db.errors import HierarchyIncompleteError, HierarchyMismatchError
from voscus.db.project_service import ProjectNotFoundError, ProjectService
from voscus.db.serialization import dumps_json
from voscus.db.store import append_audit_event
from voscus.db.txn import immediate_transaction
from voscus.domain_model.action import ActorRef
from voscus.domain_model.enums import (
    ActorType,
    RunStatus,
    SessionStatus,
    TERMINAL_RUN_STATUSES,
    TERMINAL_SESSION_STATUSES,
)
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


class SessionRunLifecycleService:
    """Sole writer for agent-owned API Session and Run records.

    **Agent-facing only.** Every read here requires BOTH a resolved
    ``project_id`` AND agent ownership. There is deliberately no way to widen
    one of these queries to a whole Project: operator/UI Project-wide reads
    live on :class:`voscus.db.project_service.ProjectOperatorReads`, a separate
    class with no agent parameter at all (docs/phase2-scope.md §10.6 D4).

    Two scopes travel together and must not be confused:

    ``project_key``   the caller-supplied lookup string. Scopes idempotency
                      keys ONLY — ``(owner_agent_id, project_scope,
                      idempotency_key)`` uniqueness is unchanged from Phase 1.
    ``project_id``    the resolved durable identity. **The authorization
                      subject.** Every ownership predicate filters on this.
    """

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._projects = ProjectService(conn)

    def start_session(  # pylint: disable=too-many-arguments
        self, *, agent_id: str, project_scope: str | None, agent_name: str,
        metadata: Mapping[str, Any], operation_key: str,
    ) -> tuple[Session, bool]:
        """Create ACTIVE session or replay the matching outer operation key."""
        scope = normalize_project_scope(project_scope)
        fingerprint = _fingerprint(
            "start_session", {"agent_name": agent_name, "metadata": dict(metadata)},
        )
        with immediate_transaction(self._conn):
            # The key scopes the idempotency namespace (unchanged from Phase 1).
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
            project_id = self._resolve_project_id(agent_id, scope)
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

    def get_session_for_agent(
        self, session_id: str, *, agent_id: str, project_scope: str | None,
    ) -> tuple[Session, str | None]:
        """Read one Session, requiring Project AND agent ownership.

        Named ``_for_agent`` so the authorization dimension is visible at every
        call site; the Project-wide counterpart is
        ``ProjectOperatorReads.list_sessions_for_project``.
        """
        scope = normalize_project_scope(project_scope)
        project_id = self._resolve_project_id(agent_id, scope)
        row = self._owned_session_row(session_id, agent_id, project_id)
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
        with immediate_transaction(self._conn):
            project_id = self._resolve_project_id(agent_id, scope)
            row = self._owned_session_row(session_id, agent_id, project_id)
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
            # The ownership predicate is repeated in the UPDATE itself, not
            # merely proven by _owned_session_row above. Relying on an earlier
            # statement in the transaction makes correctness POSITIONAL — a
            # later reorder would silently drop the check with no test failing.
            ended_at = _now().isoformat()
            failure_code = "reported_failed" if status is SessionStatus.FAILED else None
            failure_summary = summary if status is SessionStatus.FAILED else None
            updated = self._conn.execute(
                """UPDATE sessions SET status = ?, ended_at = ?,
                       failure_code = ?, failure_summary = ?, summary = ?,
                       completion_idempotency_key = ?, completion_fingerprint = ?
                   WHERE session_id = ? AND owner_agent_id = ? AND project_id = ?
                     AND status = 'active'""",
                (
                    status.value, ended_at, failure_code, failure_summary, summary,
                    operation_key, fingerprint, session_id, agent_id, project_id,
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
        with immediate_transaction(self._conn):
            project_id = self._resolve_project_id(agent_id, scope)
            session_row = self._owned_session_row(session_id, agent_id, project_id)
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

    def get_run_for_agent(
        self, run_id: str, *, agent_id: str, project_scope: str | None,
    ) -> tuple[Run, str, str | None]:
        """Read one Run, requiring Project AND agent ownership."""
        scope = normalize_project_scope(project_scope)
        project_id = self._resolve_project_id(agent_id, scope)
        row = self._owned_run_row(run_id, agent_id, project_id)
        run = domain_store.load_run(self._conn, run_id)
        assert run is not None
        return run, row["objective"], row["summary"]

    def resolve_hierarchy(  # pylint: disable=too-many-arguments
        self, *, agent_id: str, project_scope: str | None,
        session_id: str | None, run_id: str | None,
        require_active: bool,
    ) -> tuple[str | None, str | None, str | None]:
        """Authorize and resolve an optional Session/Run linkage.

        Returns either ``(None, None, None)`` (standalone) or a fully populated
        triple. There is deliberately no third shape: an Action is wholly
        outside the Phase 2 hierarchy or wholly inside it
        (docs/phase2-scope.md 5.4).

        Order is load-bearing. **Authorization is resolved before shape** so an
        id the caller may not see raises the non-disclosing
        ``LifecycleNotFoundError``, and ``HierarchyMismatchError`` is reachable
        only once the caller is authorized for BOTH ids under the resolved
        (project_id, agent) pair — at which point 409 reveals nothing they were
        not already entitled to.
        """
        if session_id is None and run_id is None:
            return None, None, None
        if session_id is None or run_id is None:
            # Half-linked. Refused before any lookup, so it discloses nothing.
            missing = "run_id" if run_id is None else "session_id"
            raise HierarchyIncompleteError(
                f"linking to a Phase 2 workflow requires both session_id and "
                f"run_id; {missing} is missing"
            )
        scope = normalize_project_scope(project_scope)
        project_id = self._resolve_project_id(agent_id, scope)
        session = self._owned_session_row(session_id, agent_id, project_id)
        if require_active and SessionStatus(session["status"]) is not SessionStatus.ACTIVE:
            raise LifecycleTransitionError("session is terminal")
        run = self._owned_run_row(run_id, agent_id, project_id)
        if run["session_id"] != session_id:
            # Both ids authorized under this project+agent, but they are not one
            # hierarchy. Naming that is safe precisely because authorization
            # already passed for both.
            raise HierarchyMismatchError(
                f"run {run_id!r} belongs to session {run['session_id']!r}, "
                f"not {session_id!r}"
            )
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
        with immediate_transaction(self._conn):
            project_id = self._resolve_project_id(agent_id, scope)
            row = self._owned_run_row(run_id, agent_id, project_id)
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
                   WHERE run_id = ? AND owner_agent_id = ? AND project_id = ?
                     AND status IN ('pending', 'running')""",
                (
                    status.value, now.isoformat(), now.isoformat(), failure_code,
                    failure_summary, summary, operation_key, fingerprint, run_id,
                    agent_id, project_id,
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

    def _resolve_project_id(self, agent_id: str, project_key: str) -> str:
        """Resolve a caller key to the durable project_id for authorization.

        Delegates to :meth:`ProjectService.resolve_key_for_agent`, the
        single canonical resolution path in the system, and translates its
        error into this module's vocabulary so callers keep one exception
        type. That translation is the only reason this wrapper exists.

        **Never creates.** An unknown key, or one this agent holds no grant
        for, is an error rather than an invitation to provision -- Projects
        come from the operator-authorized POST /projects and nowhere else
        (docs/phase2-scope.md 10.2). Both misses raise identically, so an
        agent cannot tell 'no such Project' from 'not yours'.
        """
        try:
            return self._projects.resolve_key_for_agent(
                project_key=project_key, agent_id=agent_id,
            )
        except ProjectNotFoundError as exc:
            raise LifecycleNotFoundError("project not found") from exc

    def _owned_session_row(self, session_id: str, agent_id: str, project_id: str):
        """Both authorization dimensions, on the DURABLE identity.

        Filters on project_id, never on the caller-supplied key: the key scopes
        idempotency, the id carries authority (§10.6). Raises the same
        LifecycleNotFoundError whether the row is absent, owned by another
        agent, or in another Project — the non-disclosing contract.
        """
        row = self._conn.execute(
            """SELECT * FROM sessions WHERE session_id = ?
               AND owner_agent_id = ? AND project_id = ?""",
            (session_id, agent_id, project_id),
        ).fetchone()
        if row is None:
            raise LifecycleNotFoundError("session not found")
        return row

    def _owned_run_row(self, run_id: str, agent_id: str, project_id: str):
        """See :meth:`_owned_session_row` — same two dimensions, same contract."""
        row = self._conn.execute(
            """SELECT * FROM runs WHERE run_id = ?
               AND owner_agent_id = ? AND project_id = ?""",
            (run_id, agent_id, project_id),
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
