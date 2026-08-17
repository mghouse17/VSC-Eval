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
from voscus.db.store import DatabaseError
from voscus.domain_model.action import Action, ActorRef, TargetRef
from voscus.domain_model.approval import Approval
from voscus.domain_model.decision import Decision, risk_level_for_score
from voscus.domain_model.enums import ActorType, DecisionOutcome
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


def link_action_hierarchy(
    conn: sqlite3.Connection,
    action_id: str,
    *,
    project_id: str | None,
    session_id: str | None,
    run_id: str | None,
) -> None:
    """Attach an already-recorded action (voscus.db.store.record_action) to its
    Project/Session/Run. Separate from record_action() so Phase 0's insert
    statement and its exact column list are never modified.
    """
    cur = conn.execute(
        "UPDATE actions SET project_id = ?, session_id = ?, run_id = ? WHERE action_id = ?",
        (project_id, session_id, run_id, action_id),
    )
    if cur.rowcount == 0:
        raise DatabaseError(f"No action found with action_id {action_id!r}")


def link_decision_hierarchy(
    conn: sqlite3.Connection,
    decision_id: str,
    *,
    project_id: str | None,
    session_id: str | None,
    run_id: str | None,
) -> None:
    """Attach an already-recorded decision (voscus.db.store.record_decision)
    to its Project/Session/Run. Symmetric with link_action_hierarchy(), for
    the same reason: Phase 0's record_decision() insert statement is never
    modified.
    """
    cur = conn.execute(
        "UPDATE decisions SET project_id = ?, session_id = ?, run_id = ? WHERE decision_id = ?",
        (project_id, session_id, run_id, decision_id),
    )
    if cur.rowcount == 0:
        raise DatabaseError(f"No decision found with decision_id {decision_id!r}")


def load_project(conn: sqlite3.Connection, project_id: str) -> Project | None:
    row = conn.execute("SELECT * FROM projects WHERE project_id = ?", (project_id,)).fetchone()
    if row is None:
        return None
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
    )
