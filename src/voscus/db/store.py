"""SQLite persistence layer for Voscus Core governance events.

All store functions execute DML without committing. Transaction ownership belongs
entirely to the caller. Use ``with conn:`` to wrap multi-step atomic flows.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from voscus.db.audit_hash import (
    canonicalize_audit_row,
    compute_entry_hash,
    get_latest_audit_hash,
)
from voscus.db.serialization import dumps_json
from voscus.engine.action_schema import Action
from voscus.engine.decision_engine import DecisionResult
from voscus.engine.explanation_engine import Explanation

_MIGRATIONS_DIR = Path(__file__).parent / "migrations"

_VALID_URGENCY: frozenset[str] = frozenset({"low", "medium", "high", "critical"})
_VALID_RESOLVE_STATUS: frozenset[str] = frozenset({"approved", "rejected", "cancelled"})
_VALID_ACTOR_TYPE: frozenset[str] = frozenset({"agent", "human", "system", "admin"})
_VALID_EVENT_TYPE: frozenset[str] = frozenset({
    "action_recorded",
    "decision_recorded",
    "escalation_created",
    "escalation_resolved",
    "policy_reloaded",
    "human_review_recorded",
})


class DatabaseError(ValueError):
    """Raised by the store layer when an operation cannot be completed due to invalid input.

    This is an application-level validation error. SQLite constraint violations
    (FK, PK, CHECK) propagate as ``sqlite3.IntegrityError`` and are never wrapped.
    """


def connect_db(path: str | Path) -> sqlite3.Connection:
    """Open a SQLite connection and enable foreign key enforcement."""
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA foreign_keys = ON")
    conn.row_factory = sqlite3.Row
    return conn


def initialize_db(conn: sqlite3.Connection) -> None:
    """Apply all pending migrations in lexicographic order.

    Migration files must follow the ``NNN_name.sql`` naming convention so that
    ``sorted()`` produces the correct application order (001_, 002_, 003_, ...).
    Each migration is skipped if its version already exists in schema_migrations,
    making the runner safe to call on any DB state (fresh, partially migrated, or fully up-to-date).
    """
    migration_paths = sorted(_MIGRATIONS_DIR.glob("*.sql"), key=lambda p: p.name)
    for migration_path in migration_paths:
        version = migration_path.stem
        try:
            row = conn.execute(
                "SELECT 1 FROM schema_migrations WHERE version = ?", (version,)
            ).fetchone()
            if row is not None:
                continue
        except Exception:
            pass  # schema_migrations table doesn't exist yet — first migration creates it
        sql = migration_path.read_text(encoding="utf-8")
        conn.executescript(sql)
    # executescript() can reset the FK pragma; restore it.
    conn.execute("PRAGMA foreign_keys = ON")


def record_action(conn: sqlite3.Connection, action: Action) -> str:
    """Insert a governance action into the actions table.

    Returns the action_id string. Caller owns the transaction.
    Raises DatabaseError for invalid input; sqlite3.IntegrityError for PK conflicts.
    """
    if not isinstance(action, Action):
        raise DatabaseError(
            f"action must be an Action instance, got {type(action).__name__!r}"
        )
    d = action.to_dict()
    payload_json = dumps_json(d["payload"])
    conn.execute(
        """
        INSERT INTO actions
            (action_id, timestamp, agent_id, action_type,
             target_system, target_resource, payload_json)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            d["id"],
            d["timestamp"],
            d["agent_id"],
            d["action_type"],
            d["target_system"],
            d["target_resource"],
            payload_json,
        ),
    )
    return str(d["id"])


def record_decision(
    conn: sqlite3.Connection,
    action_id: str,
    decision_result: DecisionResult,
    explanation: Explanation | None = None,
) -> str:
    """Insert a decision linked to an action.

    Returns the generated decision_id. Caller owns the transaction.
    The ``explanation`` parameter calls ``explanation.to_dict()``; any Explanation
    refactor must preserve that method or persistence will break.
    """
    if not isinstance(action_id, str):
        raise DatabaseError(
            f"action_id must be a str, got {type(action_id).__name__!r}"
        )
    if not isinstance(decision_result, DecisionResult):
        raise DatabaseError(
            "decision_result must be a DecisionResult instance, "
            f"got {type(decision_result).__name__!r}"
        )
    decision_id = str(uuid4())
    triggered_rules_json = dumps_json(list(decision_result.triggered_rules))
    risk_scores_json = dumps_json(decision_result.risk_scores.to_dict())
    blast_radius_json = dumps_json(decision_result.blast_radius.to_dict())
    explanation_json = dumps_json(explanation.to_dict()) if explanation is not None else None
    conn.execute(
        """
        INSERT INTO decisions
            (decision_id, action_id, decision, triggered_rules_json,
             risk_scores_json, blast_radius_json, explanation_json, policy_version)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            decision_id,
            action_id,
            decision_result.decision.value,
            triggered_rules_json,
            risk_scores_json,
            blast_radius_json,
            explanation_json,
            decision_result.policy_version,
        ),
    )
    return decision_id


def create_escalation(
    conn: sqlite3.Connection,
    decision_id: str,
    role: str,
    urgency: str,
) -> str:
    """Insert a pending escalation and emit an escalation_created audit event.

    Returns the generated escalation_id. Caller owns the transaction.
    Raises DatabaseError for invalid urgency; sqlite3.IntegrityError for FK violations.
    """
    if urgency not in _VALID_URGENCY:
        raise DatabaseError(
            f"urgency must be one of {sorted(_VALID_URGENCY)!r}, got {urgency!r}"
        )
    escalation_id = str(uuid4())
    conn.execute(
        """
        INSERT INTO escalations (escalation_id, decision_id, role, urgency, status)
        VALUES (?, ?, ?, ?, 'pending')
        """,
        (escalation_id, decision_id, role, urgency),
    )
    row = conn.execute(
        "SELECT action_id FROM decisions WHERE decision_id = ?",
        (decision_id,),
    ).fetchone()
    if row is not None:
        _insert_audit_event(
            conn,
            action_id=row["action_id"],
            decision_id=decision_id,
            escalation_id=escalation_id,
            event_type="escalation_created",
            actor_type="system",
            actor_id="voscus",
            metadata_json=dumps_json({
                "audit_schema_version": "1.0",
                "role": role,
                "urgency": urgency,
                "status": "pending",
            }),
        )
    return escalation_id


def resolve_escalation(
    conn: sqlite3.Connection,
    escalation_id: str,
    status: str,
    human_review: dict[str, Any] | None = None,
) -> None:
    """Update an escalation from pending to a resolved status.

    Raises DatabaseError if the status is invalid, if the escalation is not found,
    or if it has already been resolved (double-resolve protection).
    Emits an escalation_resolved audit event when human_review is provided.

    Expected human_review shape (documented, not structurally enforced)::

        {"reviewer": "alice", "decision": "approved", "notes": "...", "timestamp": "..."}

    Caller owns the transaction.
    """
    if status not in _VALID_RESOLVE_STATUS:
        raise DatabaseError(
            f"status must be one of {sorted(_VALID_RESOLVE_STATUS)!r}, got {status!r}"
        )
    lookup = conn.execute(
        """
        SELECT e.decision_id, d.action_id
        FROM escalations e
        JOIN decisions d ON e.decision_id = d.decision_id
        WHERE e.escalation_id = ?
        """,
        (escalation_id,),
    ).fetchone()
    resolved_at = datetime.now(timezone.utc).isoformat()
    cur = conn.execute(
        """
        UPDATE escalations
        SET status = ?, resolved_at = ?
        WHERE escalation_id = ? AND status = 'pending'
        """,
        (status, resolved_at, escalation_id),
    )
    if cur.rowcount == 0:
        raise DatabaseError(
            f"escalation {escalation_id!r} not found or already resolved"
        )
    if human_review is not None:
        try:
            human_review_json = dumps_json(human_review)
        except TypeError as exc:
            raise DatabaseError(
                f"human_review is not JSON-serializable: {exc}"
            ) from exc
        if lookup is not None:
            _insert_audit_event(
                conn,
                action_id=lookup["action_id"],
                decision_id=lookup["decision_id"],
                escalation_id=escalation_id,
                event_type="escalation_resolved",
                actor_type="human",
                actor_id=str(human_review.get("reviewer", "unknown")),
                human_review_json=human_review_json,
            )


# pylint: disable=too-many-arguments,too-many-locals
def append_audit_event(
    conn: sqlite3.Connection,
    *,
    action_id: str | None = None,
    event_type: str,
    actor_type: str,
    actor_id: str,
    decision_id: str | None = None,
    escalation_id: str | None = None,
    decision: str | None = None,
    triggered_rules: Any | None = None,
    risk_scores: Any | None = None,
    blast_radius: Any | None = None,
    human_review: Any | None = None,
    metadata: Any | None = None,
) -> str:
    """Append an event to the audit log and return the generated audit_id.

    This is the only public entry point for writing to audit_log.
    No update or delete helpers exist — audit_log is append-only through this API.
    All JSON fields accept raw Python objects (dicts, lists); serialization is
    handled internally. Callers must never pre-serialize values.

    DB-level immutability: BEFORE UPDATE/DELETE triggers on audit_log raise
    sqlite3.OperationalError for any mutation attempt.

    Caller owns the transaction.
    """
    if event_type not in _VALID_EVENT_TYPE:
        raise DatabaseError(
            f"event_type must be one of {sorted(_VALID_EVENT_TYPE)!r}, got {event_type!r}"
        )
    if actor_type not in _VALID_ACTOR_TYPE:
        raise DatabaseError(
            f"actor_type must be one of {sorted(_VALID_ACTOR_TYPE)!r}, got {actor_type!r}"
        )
    try:
        triggered_rules_json = dumps_json(triggered_rules) if triggered_rules is not None else None
        risk_scores_json = dumps_json(risk_scores) if risk_scores is not None else None
        blast_radius_json = dumps_json(blast_radius) if blast_radius is not None else None
        human_review_json = dumps_json(human_review) if human_review is not None else None
        metadata_json = dumps_json(metadata) if metadata is not None else None
    except TypeError as exc:
        raise DatabaseError(f"audit field is not JSON-serializable: {exc}") from exc
    return _insert_audit_event(
        conn,
        action_id=action_id,
        event_type=event_type,
        actor_type=actor_type,
        actor_id=actor_id,
        decision_id=decision_id,
        escalation_id=escalation_id,
        decision=decision,
        triggered_rules_json=triggered_rules_json,
        risk_scores_json=risk_scores_json,
        blast_radius_json=blast_radius_json,
        human_review_json=human_review_json,
        metadata_json=metadata_json,
    )


# pylint: disable=too-many-arguments,too-many-locals
def _insert_audit_event(
    conn: sqlite3.Connection,
    *,
    action_id: str | None = None,
    event_type: str,
    actor_type: str,
    actor_id: str,
    decision_id: str | None = None,
    escalation_id: str | None = None,
    decision: str | None = None,
    triggered_rules_json: str | None = None,
    risk_scores_json: str | None = None,
    blast_radius_json: str | None = None,
    human_review_json: str | None = None,
    metadata_json: str | None = None,
) -> str:
    """Insert a raw audit_log row with hash-chain columns. No validation or commit.

    Private helper used by create_escalation, resolve_escalation, and
    append_audit_event. Callers are responsible for validation and transactions.
    """
    audit_id = str(uuid4())
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    previous_hash = get_latest_audit_hash(conn)
    canonical = canonicalize_audit_row({
        "audit_id": audit_id,
        "action_id": action_id,
        "decision_id": decision_id,
        "escalation_id": escalation_id,
        "event_type": event_type,
        "actor_type": actor_type,
        "actor_id": actor_id,
        "decision": decision,
        "triggered_rules_json": triggered_rules_json,
        "risk_scores_json": risk_scores_json,
        "blast_radius_json": blast_radius_json,
        "human_review_json": human_review_json,
        "metadata_json": metadata_json,
        "created_at": created_at,
    })
    entry_hash = compute_entry_hash(canonical, previous_hash)

    conn.execute(
        """
        INSERT INTO audit_log (
            audit_id, action_id, decision_id, escalation_id,
            event_type, actor_type, actor_id,
            decision, triggered_rules_json, risk_scores_json,
            blast_radius_json, human_review_json, metadata_json,
            previous_hash, entry_hash, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            audit_id,
            action_id,
            decision_id,
            escalation_id,
            event_type,
            actor_type,
            actor_id,
            decision,
            triggered_rules_json,
            risk_scores_json,
            blast_radius_json,
            human_review_json,
            metadata_json,
            previous_hash,
            entry_hash,
            created_at,
        ),
    )
    return audit_id
