"""SQLite persistence primitives for the Phase 1 canonical domain model
(Project, Session, Run, Execution) plus read-adapters that reconstruct
canonical Decision/Approval/Action objects from Phase 0's existing tables.

Follows exactly the conventions already established in ``voscus.db.store``:
every function here executes DML without committing (the caller owns the
transaction via ``with conn:``), returns the row's id on insert, and raises
``DatabaseError`` for application-level validation failures while letting
``sqlite3.IntegrityError`` propagate unchanged for constraint violations.

Scope note: this module intentionally provides insert + load primitives
only — no update/lifecycle-transition helpers, no Flask routes, no CLI
commands. Wiring these into an actual product workflow (a policy-assignment
UI, a run-orchestration service, an execution dispatcher) is explicitly out
of scope for Phase 1 data modeling; see docs/domain-model.md "Scope
Boundary".
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from voscus.db.serialization import dumps_json
from voscus.db.errors import (
    HierarchyIncompleteError,
    HierarchyMismatchError,
    HierarchyReparentError,
    TerminalLifecycleLinkError,
)
from voscus.db.store import DatabaseError, append_audit_event
from voscus.db.txn import unit_of_work
from voscus.domain_model.action import Action, ActorRef, TargetRef
from voscus.domain_model.approval import Approval
from voscus.domain_model.decision import Decision, risk_level_for_score
from voscus.domain_model.enums import ActorType, DecisionOutcome, RunStatus, SessionStatus
from voscus.domain_model.execution import Execution
from voscus.domain_model.project import Project
from voscus.domain_model.run import Run
from voscus.domain_model.session import Session
from voscus.engine.action_schema import Action as EngineAction

__all__ = [
    "insert_project",
    "insert_session",
    "insert_run",
    "insert_execution",
    "cas_update_execution_status",
    "find_execution_by_idempotency_key",
    "load_project",
    "load_session",
    "load_run",
    "load_execution",
    "load_decision",
    "load_approval",
    "load_canonical_action",
    "audit_hierarchy_rejection",
    "link_action_hierarchy",
    "link_decision_hierarchy",
]


def insert_project(conn: sqlite3.Connection, project: Project) -> str:
    """Insert a canonical Project. Returns project_id. Caller owns the transaction."""
    if not isinstance(project, Project):
        raise DatabaseError(f"project must be a Project instance, got {type(project).__name__!r}")
    d = project.to_dict()
    conn.execute(
        """
        INSERT INTO projects
            (project_id, schema_version, name, description, status,
             default_policy_id, default_policy_version, settings_json,
             metadata_json, created_at, updated_at, created_by)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            d["project_id"], d["schema_version"], d["name"], d["description"], d["status"],
            d["default_policy_id"], d["default_policy_version"], dumps_json(d["settings"]),
            dumps_json(d["metadata"]), d["created_at"], d["updated_at"], d["created_by"],
        ),
    )
    return d["project_id"]


def insert_session(conn: sqlite3.Connection, session: Session) -> str:
    """Insert a canonical Session. Returns session_id. Caller owns the transaction."""
    if not isinstance(session, Session):
        raise DatabaseError(f"session must be a Session instance, got {type(session).__name__!r}")
    d = session.to_dict()
    conn.execute(
        """
        INSERT INTO sessions
            (session_id, schema_version, project_id, external_session_id,
             actor_json, source, status, started_at, ended_at,
             failure_code, failure_summary, metadata_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            d["session_id"], d["schema_version"], d["project_id"], d["external_session_id"],
            dumps_json(d["actor"]), d["source"], d["status"], d["started_at"], d["ended_at"],
            d["failure_code"], d["failure_summary"],
            dumps_json(d["metadata"]), d["created_at"],
        ),
    )
    return d["session_id"]


def insert_run(conn: sqlite3.Connection, run: Run) -> str:
    """Insert a canonical Run. Returns run_id. Caller owns the transaction."""
    if not isinstance(run, Run):
        raise DatabaseError(f"run must be a Run instance, got {type(run).__name__!r}")
    d = run.to_dict()
    conn.execute(
        """
        INSERT INTO runs
            (run_id, schema_version, project_id, session_id, external_run_id,
             run_type, status, initiated_by, started_at, completed_at,
             failure_code, failure_summary, parent_run_id, retry_of_run_id,
             sequence_number, metadata_json, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            d["run_id"], d["schema_version"], d["project_id"], d["session_id"],
            d["external_run_id"], d["run_type"], d["status"], d["initiated_by"],
            d["started_at"], d["completed_at"], d["failure_code"], d["failure_summary"],
            d["parent_run_id"], d["retry_of_run_id"], d["sequence_number"],
            dumps_json(d["metadata"]), d["created_at"], d["updated_at"],
        ),
    )
    return d["run_id"]


# Execution columns the service may set through a status compare-and-swap. The
# ExecutionService is the only writer; this allowlist keeps cas_update_execution_
# status() from ever interpolating an untrusted column name into SQL.
_UPDATABLE_EXECUTION_COLUMNS = frozenset(
    {
        "status", "authorized_at", "started_at", "completed_at", "timed_out_at",
        "unknown_at", "cancelled_at", "last_reconciliation_attempt_at",
        "result_summary", "result_reference", "failure_code", "failure_summary",
        "cancellation_reason", "observed_effects_json",
        "lease_owner", "lease_expires_at", "heartbeat_at",
    }
)


def insert_execution(conn: sqlite3.Connection, execution: Execution) -> str:
    """Insert a canonical Execution. Returns execution_id. Caller owns the transaction.

    Raises DatabaseError for a non-Execution; sqlite3.IntegrityError propagates
    unchanged (e.g. the (project_id, idempotency_key) unique-index collision the
    ExecutionService uses for idempotency).
    """
    if not isinstance(execution, Execution):
        raise DatabaseError(
            f"execution must be an Execution instance, got {type(execution).__name__!r}"
        )
    d = execution.to_dict()
    conn.execute(
        """
        INSERT INTO executions
            (execution_id, schema_version, action_id, decision_id, approval_id,
             project_id, session_id, run_id, status, executor_type, executor_id,
             request_id, request_fingerprint, idempotency_key, retry_of_execution_id,
             attempt_number, started_at, authorized_at, completed_at, timed_out_at,
             unknown_at, cancelled_at, last_reconciliation_attempt_at, result_summary,
             result_reference, failure_code, failure_summary, cancellation_reason,
             observed_effects_json, metadata_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            d["execution_id"], d["schema_version"], d["action_id"], d["decision_id"],
            d["approval_id"], d["project_id"], d["session_id"], d["run_id"], d["status"],
            d["executor_type"], d["executor_id"], d["request_id"], d["request_fingerprint"],
            d["idempotency_key"], d["retry_of_execution_id"], d["attempt_number"],
            d["started_at"], d["authorized_at"], d["completed_at"], d["timed_out_at"],
            d["unknown_at"], d["cancelled_at"], d["last_reconciliation_attempt_at"],
            d["result_summary"], d["result_reference"], d["failure_code"],
            d["failure_summary"], d["cancellation_reason"],
            dumps_json(d["observed_effects"]) if d["observed_effects"] is not None else None,
            dumps_json(d["metadata"]), d["created_at"],
        ),
    )
    return d["execution_id"]


def cas_update_execution_status(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection,
    execution_id: str,
    *,
    expected_status: str,
    updates: dict[str, Any],
    lease_owner: str | None = None,
    fencing_token: int | None = None,
    lease_valid_at: str | None = None,
) -> int:
    """Compare-and-swap an execution's status: ``UPDATE ... WHERE execution_id=?
    AND status=?``. Returns the affected rowcount (0 if the execution is absent
    OR its status no longer matches ``expected_status`` — the caller distinguishes
    the two). ``updates`` must include ``status`` and any columns to set; every
    key must be in _UPDATABLE_EXECUTION_COLUMNS. Caller owns the transaction.
    """
    if "status" not in updates:
        raise DatabaseError("cas_update_execution_status requires a 'status' update")
    unknown = sorted(set(updates) - _UPDATABLE_EXECUTION_COLUMNS)
    if unknown:
        raise DatabaseError(f"Non-updatable execution column(s): {', '.join(unknown)}")
    set_clause = ", ".join(f"{col} = ?" for col in updates)
    where = "execution_id = ? AND status = ?"
    params = [*updates.values(), execution_id, expected_status]
    if lease_owner is not None or fencing_token is not None or lease_valid_at is not None:
        if lease_owner is None or fencing_token is None or lease_valid_at is None:
            raise DatabaseError("lease CAS requires owner, fencing token, and validation time")
        where += (
            " AND lease_owner = ? AND fencing_token = ? "
            "AND lease_expires_at > ? "
            "AND (execution_deadline_at IS NULL OR execution_deadline_at > ?)"
        )
        params.extend((lease_owner, fencing_token, lease_valid_at, lease_valid_at))
    cur = conn.execute(
        f"UPDATE executions SET {set_clause} WHERE {where}",
        params,
    )
    return cur.rowcount


def find_execution_by_idempotency_key(
    conn: sqlite3.Connection, project_id: str | None, idempotency_key: str
) -> Execution | None:
    """Return the Execution for (project_id, idempotency_key), or None.

    Mirrors the composite partial-unique index. ``project_id IS ?`` matches the
    NULL-project case correctly (SQLite ``= NULL`` never matches).
    """
    row = conn.execute(
        "SELECT * FROM executions WHERE project_id IS ? AND idempotency_key = ?",
        (project_id, idempotency_key),
    ).fetchone()
    if row is None:
        return None
    return _execution_from_row(dict(row))


def find_execution_by_attempt_identity(
    conn: sqlite3.Connection,
    *,
    decision_id: str,
    retry_of_execution_id: str | None,
) -> Execution | None:
    """Return the existing root or retry child for one logical attempt slot."""
    if retry_of_execution_id is None:
        row = conn.execute(
            "SELECT * FROM executions WHERE decision_id = ? "
            "AND retry_of_execution_id IS NULL",
            (decision_id,),
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT * FROM executions WHERE retry_of_execution_id = ?",
            (retry_of_execution_id,),
        ).fetchone()
    if row is None:
        return None
    return _execution_from_row(dict(row))


_HIERARCHY_COLUMNS = ("project_id", "session_id", "run_id")


def _validate_link_shape(
    project_id: str | None, session_id: str | None, run_id: str | None,
) -> bool:
    """Enforce the two-shapes rule; return True when fully linked.

    Phase 2 permits exactly ``(NULL, NULL, NULL)`` or ``(set, set, set)``.
    Anything between is refused HERE as well as by the table CHECK, so a caller
    gets a typed error rather than a raw constraint failure, and so the rule
    holds even against a database that predates the constraint.
    """
    present = [value is not None for value in (project_id, session_id, run_id)]
    if all(present):
        return True
    if not any(present):
        return False
    supplied = [
        name for name, value in zip(_HIERARCHY_COLUMNS, (project_id, session_id, run_id))
        if value is not None
    ]
    raise HierarchyIncompleteError(
        "hierarchy linkage must supply project_id, session_id and run_id together "
        f"or none of them; got only {', '.join(supplied)}"
    )


def _link_hierarchy(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection,
    *,
    table: str,
    id_column: str,
    row_id: str,
    project_id: str | None,
    session_id: str | None,
    run_id: str | None,
) -> bool:
    """Write-once hierarchy linkage. Returns True if this call did the linking.

    Guarded UPDATE + disambiguating re-read, the pattern already used by
    ``cas_update_execution_status`` and ``operation_ledger.transition``: the
    ``IS NULL`` predicate lives in the statement, so two concurrent first-links
    cannot both win and the loser is told precisely why. Never last-write-wins.

    Returns False for an idempotent replay of the IDENTICAL linkage, so callers
    can skip duplicate side effects. Caller owns the transaction.
    """
    if not _validate_link_shape(project_id, session_id, run_id):
        return False  # (NULL, NULL, NULL): standalone, nothing to write.

    # The lifecycle predicates live IN the statement, beside the write-once
    # predicate, for the same reason: a check made by an earlier statement in
    # the transaction is only as good as the ordering of that transaction, and
    # this primitive is called from three services with three different
    # transaction shapes. Inlining them stays correct even for a caller holding
    # only a deferred transaction.
    cur = conn.execute(
        f"""UPDATE {table} SET project_id = ?, session_id = ?, run_id = ?
            WHERE {id_column} = ?
              AND project_id IS NULL AND session_id IS NULL
              AND run_id IS NULL
              AND EXISTS (
                  SELECT 1 FROM sessions AS s
                  JOIN runs AS r ON r.session_id = s.session_id
                  WHERE s.session_id = ? AND s.project_id = ? AND s.status = ?
                    AND r.run_id = ? AND r.project_id = ? AND r.status = ?
              )""",  # nosec B608 - fixed internal names
        (
            project_id, session_id, run_id, row_id,
            session_id, project_id, SessionStatus.ACTIVE.value,
            run_id, project_id, RunStatus.RUNNING.value,
        ),
    )
    if cur.rowcount == 1:
        return True

    # Lost the guard. Disambiguated in a fixed order, because an UPDATE whose
    # WHERE fails never reaches the migration 033 triggers -- nothing else in
    # the schema classifies these for us.
    existing = conn.execute(
        f"SELECT project_id, session_id, run_id FROM {table} "  # nosec B608 - fixed names
        f"WHERE {id_column} = ?",
        (row_id,),
    ).fetchone()
    if existing is None:
        raise DatabaseError(f"No {id_column[:-3]} found with {id_column} {row_id!r}")
    current = (existing["project_id"], existing["session_id"], existing["run_id"])
    if current == (project_id, session_id, run_id):
        # Identical replay: a no-op, not a conflict -- and deliberately decided
        # BEFORE any lifecycle check. Re-requesting the linkage a row already
        # has must keep succeeding after its Session ends, or retrying a
        # committed operation would start failing as history closed behind it.
        return False
    if current != (None, None, None):
        raise HierarchyReparentError(
            f"{table[:-1]} {row_id!r} is already linked to "
            f"project={current[0]!r} session={current[1]!r} run={current[2]!r} "
            "and hierarchy linkage is write-once"
        )
    # Still unlinked, so it was the EXISTS that failed.
    _raise_link_precondition(
        conn, project_id=project_id, session_id=session_id, run_id=run_id,
    )
    raise AssertionError("unreachable")  # pragma: no cover - _raise always raises


def _raise_link_precondition(
    conn: sqlite3.Connection, *, project_id: str, session_id: str, run_id: str,
) -> None:
    """Name why the linkage precondition failed. Always raises.

    Membership is reported BEFORE state so a mismatched id is never mislabelled
    "terminal" -- the two need different fixes from the caller.

    Naming a mismatch discloses nothing: every production caller resolves the
    pair through ``SessionRunLifecycleService.resolve_hierarchy`` first, so the
    caller is already authorized for both ids by the time linkage runs (the same
    argument that method's own docstring makes).
    """
    session = conn.execute(
        "SELECT project_id, status FROM sessions WHERE session_id = ?", (session_id,),
    ).fetchone()
    run = conn.execute(
        "SELECT project_id, session_id, status FROM runs WHERE run_id = ?", (run_id,),
    ).fetchone()
    if session is None:
        raise DatabaseError(f"No session found with session_id {session_id!r}")
    if run is None:
        raise DatabaseError(f"No run found with run_id {run_id!r}")
    if (
        session["project_id"] != project_id
        or run["project_id"] != project_id
        or run["session_id"] != session_id
    ):
        raise HierarchyMismatchError(
            f"hierarchy does not form one tree: session {session_id!r} is in "
            f"project {session['project_id']!r} and run {run_id!r} is in project "
            f"{run['project_id']!r} session {run['session_id']!r}, but linkage "
            f"claimed project {project_id!r} session {session_id!r}"
        )
    if session["status"] != SessionStatus.ACTIVE.value:
        raise TerminalLifecycleLinkError(
            f"session {session_id!r} is {session['status']!r}, not active; "
            "a closed session accepts no new actions"
        )
    if run["status"] != RunStatus.RUNNING.value:
        raise TerminalLifecycleLinkError(
            f"run {run_id!r} is {run['status']!r}, not running; "
            "a closed run accepts no new actions"
        )
    # Every predicate holds, yet no row was updated. Fail closed rather than
    # report a silent no-op: something changed the row between the UPDATE and
    # this re-read, and returning False would claim a linkage that never landed.
    raise DatabaseError(
        f"hierarchy linkage for {run_id!r} matched no row despite every "
        "precondition holding; the target changed concurrently"
    )


def audit_hierarchy_rejection(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection,
    *,
    reason: str,
    actor_type: str = "system",
    actor_id: str = "voscus-core",
    action_id: str | None = None,
    decision_id: str | None = None,
    attempted: tuple[str | None, str | None, str | None] | None = None,
    request_id: str | None = None,
) -> None:
    """Record a refused hierarchy linkage.

    **Call this only AFTER the transaction holding the refused mutation has
    rolled back.** Appending it inside that transaction would destroy the very
    evidence it exists to preserve — a rejection leaves no current-state change,
    so the audit row is the only trace it ever happened. This mirrors
    ``ExecutionService._commit_rejection``, which is likewise invoked once the
    failed compare-and-swap scope has exited.

    ``unit_of_work`` here commits on its own because no owner holds the
    connection at that point; inside an owned scope it would silently defer and
    roll back with the owner (see txn.py's ContextVar ownership tracking).

    One event with a machine-readable ``reason`` rather than one event type per
    failure mode, matching ``execution_transition_rejected``'s ``reason_code``.
    """
    metadata: dict[str, Any] = {"reason": reason}
    if attempted is not None:
        metadata["attempted_project_id"] = attempted[0]
        metadata["attempted_session_id"] = attempted[1]
        metadata["attempted_run_id"] = attempted[2]
    if request_id is not None:
        metadata["request_id"] = request_id
    with unit_of_work(conn):
        append_audit_event(
            conn, event_type="hierarchy_link_rejected",
            actor_type=actor_type, actor_id=actor_id,
            action_id=action_id, decision_id=decision_id,
            metadata=metadata,
        )


def link_action_hierarchy(
    conn: sqlite3.Connection,
    action_id: str,
    *,
    project_id: str | None,
    session_id: str | None,
    run_id: str | None,
) -> bool:
    """Attach an already-recorded action to its Project/Session/Run, once.

    Separate from record_action() so Phase 0's insert statement and its exact
    column list are never modified.

    Write-once (docs/phase2-scope.md 10.6): an Action may go from unlinked to
    fully linked, never to a different parent and never back to unlinked.
    Re-requesting the identical linkage returns False rather than raising.
    """
    return _link_hierarchy(
        conn, table="actions", id_column="action_id", row_id=action_id,
        project_id=project_id, session_id=session_id, run_id=run_id,
    )


def link_decision_hierarchy(
    conn: sqlite3.Connection,
    decision_id: str,
    *,
    project_id: str | None,
    session_id: str | None,
    run_id: str | None,
) -> bool:
    """Attach an already-recorded decision to its Project/Session/Run, once.

    Symmetric with link_action_hierarchy(), plus one extra rule: **the Action's
    persisted hierarchy is authoritative.** A Decision may not claim a hierarchy
    its Action does not have, so a Decision for an Action in run R1 cannot be
    linked to R2 even when every id exists and is owned by the caller.

    Checked here rather than by a CHECK because it is cross-table; a trigger
    backs it up for writers that bypass this layer.
    """
    if _validate_link_shape(project_id, session_id, run_id):
        action = conn.execute(
            """SELECT a.project_id, a.session_id, a.run_id
               FROM decisions AS d JOIN actions AS a ON a.action_id = d.action_id
               WHERE d.decision_id = ?""",
            (decision_id,),
        ).fetchone()
        if action is None:
            raise DatabaseError(f"No decision found with decision_id {decision_id!r}")
        claimed = (project_id, session_id, run_id)
        persisted = (action["project_id"], action["session_id"], action["run_id"])
        if persisted != claimed:
            raise HierarchyMismatchError(
                f"decision {decision_id!r} claims hierarchy {claimed!r} but its "
                f"action is linked to {persisted!r}; the action is authoritative"
            )
    return _link_hierarchy(
        conn, table="decisions", id_column="decision_id", row_id=decision_id,
        project_id=project_id, session_id=session_id, run_id=run_id,
    )



def project_from_row(row: sqlite3.Row) -> Project:
    """Map one ``projects`` row to a domain object.

    Split out of :func:`load_project` so a batched reader can reuse the exact
    same mapping. Two mappers would be two places for the JSON columns and the
    field names to drift, and the drift would only show up as a wrong value in
    a list body rather than as an error.
    """
    d = dict(row)
    return Project.from_dict(
        {
            "project_id": d["project_id"], "schema_version": d["schema_version"],
            "name": d["name"], "description": d["description"], "status": d["status"],
            "default_policy_id": d["default_policy_id"],
            "default_policy_version": d["default_policy_version"],
            "settings": json.loads(d["settings_json"]),
            "metadata": json.loads(d["metadata_json"]),
            "created_at": d["created_at"], "updated_at": d["updated_at"],
            "created_by": d["created_by"],
        }
    )


def load_project(conn: sqlite3.Connection, project_id: str) -> Project | None:
    row = conn.execute("SELECT * FROM projects WHERE project_id = ?", (project_id,)).fetchone()
    return None if row is None else project_from_row(row)


def load_session(conn: sqlite3.Connection, session_id: str) -> Session | None:
    row = conn.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
    if row is None:
        return None
    d = dict(row)
    return Session.from_dict(
        {
            "session_id": d["session_id"], "schema_version": d["schema_version"],
            "project_id": d["project_id"], "external_session_id": d["external_session_id"],
            "actor": json.loads(d["actor_json"]), "source": d["source"], "status": d["status"],
            "started_at": d["started_at"], "ended_at": d["ended_at"],
            "failure_code": d["failure_code"], "failure_summary": d["failure_summary"],
            "metadata": json.loads(d["metadata_json"]), "created_at": d["created_at"],
        }
    )


def load_run(conn: sqlite3.Connection, run_id: str) -> Run | None:
    row = conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
    if row is None:
        return None
    d = dict(row)
    return Run.from_dict(
        {
            "run_id": d["run_id"], "schema_version": d["schema_version"],
            "project_id": d["project_id"], "session_id": d["session_id"],
            "external_run_id": d["external_run_id"], "run_type": d["run_type"],
            "status": d["status"], "initiated_by": d["initiated_by"],
            "started_at": d["started_at"], "completed_at": d["completed_at"],
            "failure_code": d["failure_code"], "failure_summary": d["failure_summary"],
            "parent_run_id": d["parent_run_id"], "retry_of_run_id": d["retry_of_run_id"],
            "sequence_number": d["sequence_number"],
            "metadata": json.loads(d["metadata_json"]), "created_at": d["created_at"],
            "updated_at": d["updated_at"],
        }
    )


def load_execution(conn: sqlite3.Connection, execution_id: str) -> Execution | None:
    row = conn.execute(
        "SELECT * FROM executions WHERE execution_id = ?", (execution_id,)
    ).fetchone()
    if row is None:
        return None
    return _execution_from_row(dict(row))


def _execution_from_row(d: dict[str, Any]) -> Execution:
    """Reconstruct an Execution from a raw executions row dict (trusted DB read)."""
    observed_effects_json = d["observed_effects_json"]
    payload = {
        key: d[key]
        for key in (
            "execution_id", "schema_version", "action_id", "decision_id", "approval_id",
            "project_id", "session_id", "run_id", "status", "executor_type", "executor_id",
            "request_id", "request_fingerprint", "idempotency_key", "retry_of_execution_id",
            "attempt_number", "started_at", "authorized_at", "completed_at", "timed_out_at",
            "unknown_at", "cancelled_at", "last_reconciliation_attempt_at", "result_summary",
            "result_reference", "failure_code", "failure_summary", "cancellation_reason",
            "created_at",
        )
    }
    payload["observed_effects"] = (
        json.loads(observed_effects_json) if observed_effects_json is not None else None
    )
    payload["metadata"] = json.loads(d["metadata_json"])
    return Execution.from_dict(payload)


def load_decision(conn: sqlite3.Connection, decision_id: str) -> Decision | None:
    """Reconstruct a canonical Decision from the existing `decisions` table.

    Proves DB round-trip compatibility using only columns Phase 0's
    record_decision() already writes, plus the additive project_id/
    session_id/run_id/schema_version columns from migration 006 (NULL for
    rows written before it, and for rows never attached to a Run).
    """
    row = conn.execute("SELECT * FROM decisions WHERE decision_id = ?", (decision_id,)).fetchone()
    if row is None:
        return None
    d = dict(row)
    risk_scores = json.loads(d["risk_scores_json"])
    blast_radius = json.loads(d["blast_radius_json"])
    triggered_rules = json.loads(d["triggered_rules_json"])
    outcome = d["decision"]
    risk_score = risk_scores["overall_risk"]
    explanation = (
        json.loads(d["explanation_json"])["narrative"]
        if d["explanation_json"] is not None
        else f"Decision {outcome} (legacy row, no stored explanation text)"
    )
    return Decision.from_dict(
        {
            "decision_id": d["decision_id"],
            "schema_version": d.get("schema_version") or "1.0",
            "action_id": d["action_id"],
            "project_id": d.get("project_id"),
            "session_id": d.get("session_id"),
            "run_id": d.get("run_id"),
            "outcome": outcome,
            "risk_score": risk_score,
            "risk_level": risk_level_for_score(risk_score),
            "reason_codes": triggered_rules,
            "explanation": explanation,
            "policy_version": d["policy_version"],
            "evaluated_at": d["created_at"],
            "requires_approval": outcome == DecisionOutcome.ESCALATE.value,
            "evidence": {"risk_scores": risk_scores, "blast_radius": blast_radius},
        }
    )


def load_approval(conn: sqlite3.Connection, approval_id: str) -> Approval | None:
    """Reconstruct a canonical Approval from `escalations` (approval_id ==
    escalation_id), falling back to audit_log.human_review_json for
    reviewer/review_outcome/reason on rows resolved through Phase 0's
    existing resolve_escalation() path (which does not populate the new
    migration-007 columns directly — see that migration's docstring).
    """
    row = conn.execute(
        "SELECT * FROM escalations WHERE escalation_id = ?", (approval_id,)
    ).fetchone()
    if row is None:
        return None
    d = dict(row)
    reviewer, review_outcome, reason = d.get("reviewer"), d.get("review_outcome"), d.get("reason")
    if review_outcome is None and d["status"] in ("approved", "rejected"):
        audit_row = conn.execute(
            "SELECT human_review_json FROM audit_log "
            "WHERE escalation_id = ? AND event_type = 'escalation_resolved' "
            "ORDER BY rowid DESC LIMIT 1",
            (approval_id,),
        ).fetchone()
        if audit_row is not None and audit_row["human_review_json"] is not None:
            human_review = json.loads(audit_row["human_review_json"])
            reviewer = reviewer or human_review.get("reviewer")
            review_outcome = review_outcome or human_review.get("decision")
            reason = reason or human_review.get("feedback")

    decision_row = conn.execute(
        "SELECT action_id FROM decisions WHERE decision_id = ?", (d["decision_id"],)
    ).fetchone()
    if decision_row is None:
        raise DatabaseError(
            f"Escalation {approval_id!r} references a missing decision {d['decision_id']!r}"
        )

    return Approval.from_dict(
        {
            "approval_id": d["escalation_id"],
            "schema_version": d.get("schema_version") or "1.0",
            "decision_id": d["decision_id"],
            "action_id": decision_row["action_id"],
            "project_id": d.get("project_id"),
            "status": d["status"],
            "reviewer": reviewer,
            "review_outcome": review_outcome,
            "reason": reason,
            "requested_at": d["created_at"],
            "responded_at": d["resolved_at"],
            "expires_at": d.get("expires_at"),
        }
    )


def load_canonical_action(conn: sqlite3.Connection, action_id: str) -> Action | None:
    """Reconstruct a full canonical Action from Phase 0's existing tables.

    The compact `actions` row alone is lossy (it never persisted
    context/permissions/reversibility — see docs/domain-model.md "Action:
    Engine Compatibility" for why). The FULL engine Action is recoverable
    from the `action_recorded` audit_log event's metadata_json.action, which
    voscus.db.service.DatabaseService.persist_evaluation() has always
    written in full — this function is a pure read-side adapter and requires
    no change to that write path.
    """
    row = conn.execute("SELECT * FROM actions WHERE action_id = ?", (action_id,)).fetchone()
    if row is None:
        return None
    d = dict(row)
    audit_row = conn.execute(
        "SELECT metadata_json FROM audit_log "
        "WHERE action_id = ? AND event_type = 'action_recorded' "
        "ORDER BY rowid ASC LIMIT 1",
        (action_id,),
    ).fetchone()
    if audit_row is None or audit_row["metadata_json"] is None:
        raise DatabaseError(
            f"Action {action_id!r} has no action_recorded audit event; "
            "the full canonical envelope cannot be reconstructed"
        )
    metadata = json.loads(audit_row["metadata_json"])
    engine_action = EngineAction.from_dict(metadata["action"])
    source = "api" if metadata.get("request_id") is not None else "unknown"

    # ONE authority: actions.initiated_by. The audit copy is an immutable
    # historical snapshot, checked but never preferred. Both are written from
    # the same value inside persist_evaluation's single transaction, so the
    # only legitimate asymmetry is BOTH absent -- a pre-035 row, or one whose
    # origin was never recorded. Anything else means one of the two durability
    # paths wrote the wrong thing, and choosing a winner would launder that bug
    # into an answer (docs/phase2-scope.md 10.4).
    origin = d.get("initiated_by")
    snapshot = metadata.get("initiated_by")  # absent and explicit null both -> None
    if origin != snapshot:
        raise DatabaseError(
            f"Action {action_id!r} provenance disagrees: actions.initiated_by="
            f"{origin!r} but its action_recorded snapshot says {snapshot!r}; "
            "refusing to guess which write is correct"
        )

    return Action.from_engine_action(
        engine_action,
        actor=ActorRef(actor_type=ActorType.AGENT, actor_id=engine_action.agent_id),
        source=source,
        target=TargetRef(
            resource_type="resource", resource_id=engine_action.target_resource,
            provider=engine_action.target_system,
        ),
        project_id=d.get("project_id"),
        session_id=d.get("session_id"),
        run_id=d.get("run_id"),
        initiated_by=origin,
    )
