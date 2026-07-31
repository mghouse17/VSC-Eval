"""SQLite persistence layer for Voscus Core governance events.

All store functions execute DML without committing. Transaction ownership belongs
entirely to the caller. Use ``with conn:`` to wrap multi-step atomic flows.
"""

from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timedelta, timezone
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

# Canonical stored-timestamp format (matches SQLite CURRENT_TIMESTAMP and the
# audit_log created_at format). Approval expiry stamps + compares expires_at in
# this format so string ordering is correct and lexicographically comparable.
_TS_FORMAT = "%Y-%m-%d %H:%M:%S"


def _format_ts(value: datetime) -> str:
    """Render a datetime as the canonical UTC stored-timestamp string."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime(_TS_FORMAT)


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
    # Execution state-machine events (migration 009). Kept in sync with the
    # audit_log event_type CHECK constraint.
    "execution_recorded",
    "execution_transitioned",
    "execution_transition_rejected",
    "execution_reconciliation_attempted",
    # Guarded filesystem events (migration 010). Kept in sync with the
    # audit_log event_type CHECK constraint.
    "guarded_fs_preflight_rejected",
    "guarded_fs_evaluated",
    "guarded_fs_blocked",
    "guarded_fs_authorization_required",
    "guarded_fs_execution_started",
    "guarded_fs_executed",
    "guarded_fs_failed",
    # Guarded shell events (migration 011). Kept in sync with the audit_log
    # event_type CHECK constraint.
    "guarded_shell_preflight_rejected",
    "guarded_shell_evaluated",
    "guarded_shell_blocked",
    "guarded_shell_authorization_required",
    "guarded_shell_execution_started",
    "guarded_shell_executed",
    "guarded_shell_failed",
    # Guarded git events (migration 012). Kept in sync with the audit_log
    # event_type CHECK constraint.
    "guarded_git_preflight_rejected",
    "guarded_git_evaluated",
    "guarded_git_blocked",
    "guarded_git_authorization_required",
    "guarded_git_execution_started",
    "guarded_git_executed",
    "guarded_git_failed",
    # GitHub gateway events (migration 013). Kept in sync with the audit_log
    # event_type CHECK constraint.
    "github_gateway_preflight_rejected",
    "github_gateway_evaluated",
    "github_gateway_blocked",
    "github_gateway_authorization_required",
    "github_gateway_execution_started",
    "github_gateway_forwarded",
    "github_gateway_succeeded",
    "github_gateway_failed",
    # Approval expiry event (migration 015). Kept in sync with the audit_log
    # event_type CHECK constraint. Emitted by the lazy expiration sweep.
    "approval_expired",
})


class DatabaseError(ValueError):
    """Raised by the store layer when an operation cannot be completed due to invalid input.

    This is an application-level validation error. SQLite constraint violations
    (FK, PK, CHECK) propagate as ``sqlite3.IntegrityError`` and are never wrapped.
    """


class EscalationNotPendingError(DatabaseError):
    """resolve_escalation()'s conditional UPDATE matched zero rows.

    Raised only at that single site — never a catch-all for other DatabaseError
    causes — so callers can distinguish "not currently pending" (not found, or
    already resolved) from a genuine infrastructure failure.
    """


def connect_db(
    path: str | Path, *, existing_only: bool = False, read_only: bool = False,
) -> sqlite3.Connection:
    """Open a SQLite connection and enable foreign key enforcement.

    existing_only=True opens the database file in SQLite URI mode=rw (or
    mode=ro when read_only=True), which fails with sqlite3.OperationalError
    if the file does not already exist — closing the TOCTOU window between a
    separate existence check and connect(), and never silently creating an
    empty database at an operator-supplied path. The default
    (existing_only=False) is byte-for-byte the original behavior:
    sqlite3.connect(str(path)), which creates the file if absent and accepts
    ":memory:" — every existing call site (app.py, test fixtures) is untouched.

    read_only=True requires existing_only=True (a genuine SQLite-level write
    rejection only makes sense against a database that must already exist)
    and opens mode=ro instead of mode=rw — real write rejection at the
    SQLite layer, not just an application-level convention.
    """
    if read_only and not existing_only:
        raise ValueError("read_only=True requires existing_only=True")
    if existing_only:
        resolved = Path(path).expanduser().resolve()
        mode = "ro" if read_only else "rw"
        uri = f"{resolved.as_uri()}?mode={mode}"
        conn = sqlite3.connect(uri, uri=True)
    else:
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
        except Exception:  # pylint: disable=broad-except
            pass  # schema_migrations table doesn't exist yet — first migration creates it
        sql = migration_path.read_text(encoding="utf-8")
        conn.executescript(sql)
    # executescript() can reset the FK pragma; restore it.
    conn.execute("PRAGMA foreign_keys = ON")


_REQUIRED_APPROVAL_TABLES: frozenset[str] = frozenset(
    {"actions", "decisions", "escalations", "audit_log"}
)
_REQUIRED_APPROVAL_COLUMNS: dict[str, frozenset[str]] = {
    "actions": frozenset({"action_id", "action_type", "agent_id"}),
    "decisions": frozenset({
        "decision_id", "action_id", "decision", "policy_version",
        "risk_scores_json", "triggered_rules_json",
    }),
    "escalations": frozenset({
        "escalation_id", "decision_id", "role", "urgency", "status",
        "created_at", "resolved_at",
    }),
    "audit_log": frozenset({
        "audit_id", "action_id", "decision_id", "escalation_id",
        "event_type", "actor_type", "actor_id", "decision",
        "triggered_rules_json", "risk_scores_json", "blast_radius_json",
        "human_review_json", "metadata_json", "previous_hash",
        "entry_hash", "created_at",
    }),
}


def _normalize_trigger_sql(sql: str | None) -> str:
    """Whitespace/case-fold a CREATE TRIGGER statement for tolerant comparison.

    Strips "IF NOT EXISTS" and semicolons so reformatting the migration file
    doesn't spuriously break the comparison in is_schema_current().
    """
    text = re.sub(r"(?i)\bIF NOT EXISTS\b", "", sql or "")
    text = re.sub(r";", "", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text.upper()


_REQUIRED_APPROVAL_TRIGGER_SQL: dict[str, str] = {
    "prevent_audit_log_update": _normalize_trigger_sql(
        "CREATE TRIGGER prevent_audit_log_update "
        "BEFORE UPDATE ON audit_log "
        "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;"
    ),
    "prevent_audit_log_delete": _normalize_trigger_sql(
        "CREATE TRIGGER prevent_audit_log_delete "
        "BEFORE DELETE ON audit_log "
        "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;"
    ),
}


def is_schema_current(conn: sqlite3.Connection) -> bool:  # pylint: disable=too-many-return-statements
    """Fail-closed check that conn's schema exactly matches this code's expectations.

    Used by the approvals CLI before trusting a caller-supplied database path.
    Returns False (never raises for a merely-incompatible schema) if:
      - the migration manifest on disk is empty
      - conn's applied migrations don't exactly match this code's known set
        (behind OR ahead — no forward-compatibility guarantee)
      - a required table or column (read- or write-dependency) is missing
      - a required audit-immutability trigger is missing, or its definition
        doesn't match the expected normalized SQL (a same-named no-op trigger
        must not pass a name-only check)

    Scope, stated precisely: verifies migration/table/column compatibility
    plus the two real audit-immutability triggers for this workflow's
    read/write surface. It is not a claim that every audit-hash-chain or
    performance-related object is intact — no index is required here since
    every query this workflow issues is either a primary-key lookup or a full
    scan that is correct with or without one, only slower; full historical
    hash-chain integrity remains the job of voscus.db.audit_hash.verify_audit_chain().
    """
    expected = {p.stem for p in _MIGRATIONS_DIR.glob("*.sql")}
    if not expected:
        return False
    try:
        applied = {
            row["version"]
            for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
        }
        if applied != expected:
            return False

        existing_tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        if not _REQUIRED_APPROVAL_TABLES.issubset(existing_tables):
            return False
        for table, required_columns in _REQUIRED_APPROVAL_COLUMNS.items():
            existing_columns = {
                row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
            }
            if not required_columns.issubset(existing_columns):
                return False

        trigger_rows = conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'trigger'"
        ).fetchall()
        trigger_sql_by_name = {row["name"]: row["sql"] for row in trigger_rows}
        for name, expected_sql in _REQUIRED_APPROVAL_TRIGGER_SQL.items():
            actual_sql = trigger_sql_by_name.get(name)
            if actual_sql is None or _normalize_trigger_sql(actual_sql) != expected_sql:
                return False
    except sqlite3.Error:
        return False

    return True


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
    *,
    ttl_seconds: int | None = None,
) -> str:
    """Insert a pending escalation and emit an escalation_created audit event.

    Returns the generated escalation_id. Caller owns the transaction.
    Raises DatabaseError for invalid urgency; sqlite3.IntegrityError for FK violations.

    When ``ttl_seconds`` is a positive int the row is stamped with an explicit
    ``created_at`` and ``expires_at = created_at + ttl_seconds`` (both in the
    canonical UTC format) so the approval expires under the lazy sweep. When it is
    None the INSERT is byte-for-byte the original (DB-default ``created_at``,
    ``expires_at`` NULL) so approvals never expire — preserving today's behavior.
    """
    if urgency not in _VALID_URGENCY:
        raise DatabaseError(
            f"urgency must be one of {sorted(_VALID_URGENCY)!r}, got {urgency!r}"
        )
    if ttl_seconds is not None and (isinstance(ttl_seconds, bool) or ttl_seconds < 1):
        raise DatabaseError(f"ttl_seconds must be a positive integer or None, got {ttl_seconds!r}")
    escalation_id = str(uuid4())
    if ttl_seconds is None:
        conn.execute(
            """
            INSERT INTO escalations (escalation_id, decision_id, role, urgency, status)
            VALUES (?, ?, ?, ?, 'pending')
            """,
            (escalation_id, decision_id, role, urgency),
        )
    else:
        created = datetime.now(timezone.utc)
        conn.execute(
            """
            INSERT INTO escalations
                (escalation_id, decision_id, role, urgency, status, created_at, expires_at)
            VALUES (?, ?, ?, ?, 'pending', ?, ?)
            """,
            (
                escalation_id, decision_id, role, urgency,
                _format_ts(created),
                _format_ts(created + timedelta(seconds=ttl_seconds)),
            ),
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
) -> str | None:
    """Update an escalation from pending to a resolved status.

    Raises DatabaseError if the status is invalid. Raises
    EscalationNotPendingError (a DatabaseError subclass) if the escalation is
    not found, or if it has already been resolved (double-resolve protection)
    — a narrower type than the generic DatabaseError so callers can tell an
    approval-domain conflict apart from an infrastructure failure.
    Emits an escalation_resolved audit event when human_review is provided.

    Expected human_review shape (documented, not structurally enforced)::

        {"reviewer": "alice", "decision": "approved", "notes": "...", "timestamp": "..."}

    Returns the generated audit_id when human_review is provided (never
    silently None in that case — raises DatabaseError if the audit event
    could not be recorded instead); returns None when human_review is
    omitted, since no audit event was requested.

    Caller owns the transaction.
    """
    if status not in _VALID_RESOLVE_STATUS:
        raise DatabaseError(
            f"status must be one of {sorted(_VALID_RESOLVE_STATUS)!r}, got {status!r}"
        )
    lookup = conn.execute(
        """
        SELECT e.decision_id, d.action_id, d.decision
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
        raise EscalationNotPendingError(
            f"escalation {escalation_id!r} not found or already resolved"
        )
    audit_id: str | None = None
    if human_review is not None:
        try:
            human_review_json = dumps_json(human_review)
        except TypeError as exc:
            raise DatabaseError(
                f"human_review is not JSON-serializable: {exc}"
            ) from exc
        if lookup is not None:
            audit_id = _insert_audit_event(
                conn,
                action_id=lookup["action_id"],
                decision_id=lookup["decision_id"],
                escalation_id=escalation_id,
                event_type="escalation_resolved",
                actor_type="human",
                actor_id=str(human_review.get("reviewer") or "unknown"),
                decision=lookup["decision"],
                human_review_json=human_review_json,
            )
        if audit_id is None:
            raise DatabaseError(
                f"escalation {escalation_id!r} resolved but its audit event could not be recorded"
            )
    return audit_id


def expire_escalation_if_due(
    conn: sqlite3.Connection,
    escalation_id: str,
    *,
    now: datetime | None = None,
) -> bool:
    """Lazily transition a due pending escalation to 'expired' (CAS, single winner).

    Returns True iff THIS call performed the expiry transition. Only a pending row
    whose ``expires_at`` is set and has passed is affected; rows without an
    ``expires_at`` (TTL disabled) never expire. The conditional UPDATE (``WHERE
    status='pending'``) is the sole arbiter of the expire-vs-resolve race — a
    concurrent resolver/expirer that loses simply gets rowcount 0 and this returns
    False. On a winning transition an ``approval_expired`` audit event is appended
    inside the SAME transaction; if that audit write fails the transition rolls back
    (fail-closed). Caller owns the transaction.
    """
    now = now or datetime.now(timezone.utc)
    now_str = _format_ts(now)
    lookup = conn.execute(
        """
        SELECT e.decision_id, d.action_id, d.decision
        FROM escalations e
        JOIN decisions d ON e.decision_id = d.decision_id
        WHERE e.escalation_id = ?
        """,
        (escalation_id,),
    ).fetchone()
    cur = conn.execute(
        """
        UPDATE escalations
        SET status = 'expired', resolved_at = ?
        WHERE escalation_id = ?
          AND status = 'pending'
          AND expires_at IS NOT NULL
          AND datetime(expires_at) <= datetime(?)
        """,
        (now.isoformat(), escalation_id, now_str),
    )
    if cur.rowcount == 0:
        return False
    if lookup is not None:
        audit_id = _insert_audit_event(
            conn,
            action_id=lookup["action_id"],
            decision_id=lookup["decision_id"],
            escalation_id=escalation_id,
            event_type="approval_expired",
            actor_type="system",
            actor_id="voscus",
            decision=lookup["decision"],
            metadata_json=dumps_json({
                "audit_schema_version": "1.0",
                "status": "expired",
                "expired_at": now_str,
            }),
        )
        if audit_id is None:
            raise DatabaseError(
                f"escalation {escalation_id!r} expired but its audit event could not be recorded"
            )
    return True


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
