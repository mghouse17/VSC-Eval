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
    HASH_PROTOCOL_VERSION,
    canonicalize_audit_row,
    compute_entry_hash,
    get_latest_audit_hash,
)
from voscus.db.audit_linkage import linkage_violation
from voscus.db.migration_runner import apply_migrations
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
    # Phase 1 events (migration 016). Kept in sync with the audit_log
    # event_type CHECK constraint AND with audit_linkage.AUDIT_LINKAGE, whose
    # exhaustiveness test fails if a type is added here without a linkage rule.
    "approval_authorization_consumed",
    "approval_authorization_superseded",
    # Migration 019. A capability re-minted for an approval consumed by an
    # earlier attempt that crashed before minting it. Separate from
    # consumption so that counting consumption events stays a valid way to
    # look for a double-spend.
    "approval_capability_reissued",
    "recovery_operations_listed",
    "recovery_operation_inspected",
    "operation_ledger_claimed",
    "operation_ledger_responded",
    "operation_ledger_replayed",
    "operation_ledger_resumed",
    "operation_ledger_released",
    "operation_ledger_fenced",
    "operation_ledger_abandoned",
    "operation_ledger_restarted",
    "execution_reconciliation_resolved",
    "payload_rejected_unsafe",
    "legacy_ledger_migrated",
    # Session/Run lifecycle events (migration 028). Kept in sync with the
    # audit_log event_type CHECK constraint AND with
    # audit_linkage.AUDIT_LINKAGE. Sessions/Runs are not Actions, so these
    # carry no action_id/decision_id/escalation_id/execution_id — session_id/
    # run_id/project_id go in metadata_json instead.
    "session_started",
    "session_completed",
    "run_started",
    "run_completed",
    # Explicit Project provisioning (migration 032). Same shape as the 028
    # events: not Actions, so project_id/project_key/agent_id live in
    # metadata_json rather than a linkage column.
    "project_created",
    "project_grant_added",
    # Project lifecycle mutations (migration 039). Same shape again: not
    # Actions, so project_id, the changed field NAMES and the old/new status
    # live in metadata_json. Field VALUES deliberately do not -- audit is
    # canonical ordering evidence, not a second Project-state store.
    "project_updated",
    "project_archived",
    # Refused hierarchy linkage (migration 034). One event; the machine-readable
    # reason rides in metadata_json. action_id/decision_id are permitted but not
    # required — an incomplete-hierarchy rejection can precede any Action.
    "hierarchy_link_rejected",
    # Action-relationship creation (migration 036). Unlike hierarchy linkage,
    # a causal edge can be asserted long after both Actions exist, so it needs
    # its own position in the canonical ordering.
    "action_relationship_recorded",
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
    _apply_concurrency_pragmas(conn, path, read_only=read_only)
    conn.row_factory = sqlite3.Row
    return conn


def _apply_concurrency_pragmas(
    conn: sqlite3.Connection, path: str | Path, *, read_only: bool
) -> None:
    """Apply the multi-process concurrency substrate (audit P1-21).

    Applied to EVERY connection — production and test alike — so the two cannot
    diverge and a contention bug cannot hide behind test-only settings.

    ``busy_timeout`` makes a contended write wait rather than fail instantly.
    WAL lets readers proceed while a writer holds the database, which is what
    makes a second process (the reconciler) viable at all. WAL is a persistent
    property of the file, so it is set once for file-backed databases only:
    ``:memory:`` has no second process to contend with, and a read-only
    connection must not attempt the write that changing journal mode requires.
    """
    conn.execute(f"PRAGMA busy_timeout = {int(_busy_timeout_ms())}")
    if read_only or _is_memory_database(path):
        return
    try:
        conn.execute("PRAGMA journal_mode = WAL")
    except sqlite3.DatabaseError:
        # A database on a filesystem that cannot support WAL (some network
        # mounts) stays in its existing journal mode. Single-writer operation is
        # still correct there; only the concurrent reconciler is unavailable, and
        # that is a deployment property, not a silent correctness change.
        pass


def _is_memory_database(path: str | Path) -> bool:
    text = str(path)
    return text == ":memory:" or "mode=memory" in text


def _busy_timeout_ms() -> int:
    # Imported lazily: voscus.config imports nothing from voscus.db, but keeping
    # the dependency at call time avoids an import cycle if that ever changes.
    from voscus.config import Config  # pylint: disable=import-outside-toplevel

    return int(getattr(Config, "VOSCUS_SQLITE_BUSY_TIMEOUT_MS", 5_000))


def initialize_db(conn: sqlite3.Connection) -> list[str]:
    """Apply all pending migrations in lexicographic order. Returns those applied.

    Migration files must follow the ``NNN_name.sql`` naming convention so that
    ``sorted()`` produces the correct application order (001_, 002_, 003_, ...).
    Each migration is skipped if its version already exists in schema_migrations,
    making the runner safe to call on any DB state (fresh, partially migrated, or
    fully up-to-date).

    Application itself lives in :mod:`voscus.db.migration_runner`, which holds a
    cross-process lock for the whole sequence, re-reads the applied set after
    acquiring it, and applies migrations that declare ``-- voscus:atomic`` (or
    ``:rebuild``) inside a single transaction. Files with no declaration keep the
    original ``executescript`` behaviour unchanged.
    """
    return apply_migrations(conn, _MIGRATIONS_DIR)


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


def record_action(
    conn: sqlite3.Connection, action: Action, *, initiated_by: str | None = None,
) -> str:
    """Insert a governance action into the actions table.

    Returns the action_id string. Caller owns the transaction.
    Raises DatabaseError for invalid input; sqlite3.IntegrityError for PK conflicts.

    ``initiated_by`` is the ORIGIN CATEGORY (docs/phase2-scope.md 10.4), passed
    separately because the Phase 0 engine Action has no such field and rejects
    unknown ones — the value can only be determined server-side. None means
    "origin not recorded", which is how every pre-035 row reads. The column's
    CHECK enforces the closed vocabulary.

    This is a bare INSERT: it appends NO audit event. Callers wanting the
    action_recorded evidence that accompanies a recorded origin must go through
    DatabaseService.persist_evaluation, which writes both in one transaction.
    """
    if not isinstance(action, Action):
        raise DatabaseError(
            f"action must be an Action instance, got {type(action).__name__!r}"
        )
    d = action.to_dict()
    payload_json = dumps_json(d["payload"])
    columns = [
        "action_id", "timestamp", "agent_id", "action_type",
        "target_system", "target_resource", "payload_json",
    ]
    values: list[Any] = [
        d["id"], d["timestamp"], d["agent_id"], d["action_type"],
        d["target_system"], d["target_resource"], payload_json,
    ]
    # Named only when there is an origin to record. Omitting the column and
    # writing NULL are the same outcome, and omitting it keeps this INSERT
    # byte-identical to its pre-035 form -- which the historical migration
    # tests rely on, since they exercise record_action against schemas that
    # predate the column.
    if initiated_by is not None:
        columns.append("initiated_by")
        values.append(initiated_by)
    placeholders = ", ".join("?" * len(columns))
    conn.execute(
        f"INSERT INTO actions ({', '.join(columns)}) "  # nosec B608 - fixed internal names
        f"VALUES ({placeholders})",
        tuple(values),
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


def _review_field(human_review: Any | None, key: str) -> Any | None:
    """Pull one field out of a human_review mapping, or None.

    Reviewer identity and provenance are now persisted as ESCALATION COLUMNS,
    not only inside audit_log.human_review_json. Authorization has to check
    provenance, and it cannot do that by parsing the audit trail.
    """
    if human_review is None:
        return None
    if isinstance(human_review, dict):
        value = human_review.get(key)
    else:
        value = getattr(human_review, key, None)
    return value if value not in ("", None) else None


def _review_outcome(human_review: Any | None) -> str | None:
    """Return a value valid for ``escalations.review_outcome``, or None.

    A cancellation is a STATUS, not a review outcome: nobody reviewed and
    decided "cancelled". The column's CHECK admits only 'approved'/'rejected',
    so anything else is written as NULL and the outcome lives in ``status``.
    """
    outcome = _review_field(human_review, "decision")
    return outcome if outcome in ("approved", "rejected") else None


def create_escalation(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection,
    decision_id: str,
    role: str,
    urgency: str,
    *,
    ttl_seconds: int | None = None,
    policy_version: str | None = None,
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
            INSERT INTO escalations
                (escalation_id, decision_id, role, urgency, status, policy_version)
            VALUES (?, ?, ?, ?, 'pending', ?)
            """,
            (escalation_id, decision_id, role, urgency, policy_version),
        )
    else:
        created = datetime.now(timezone.utc)
        conn.execute(
            """
            INSERT INTO escalations
                (escalation_id, decision_id, role, urgency, status, created_at,
                 expires_at, policy_version)
            VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)
            """,
            (
                escalation_id, decision_id, role, urgency,
                _format_ts(created),
                _format_ts(created + timedelta(seconds=ttl_seconds)),
                policy_version,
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
        SET status = ?, resolved_at = ?,
            reviewer = COALESCE(?, reviewer),
            review_outcome = COALESCE(?, review_outcome),
            reason = COALESCE(?, reason),
            identity_source = COALESCE(?, identity_source)
        WHERE escalation_id = ? AND status = 'pending'
        """,
        (
            status, resolved_at,
            _review_field(human_review, "reviewer"),
            _review_outcome(human_review),
            _review_field(human_review, "feedback"),
            _review_field(human_review, "reviewer_identity_source"),
            escalation_id,
        ),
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
    execution_id: str | None = None,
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
    # Per-event-type linkage. A blanket "only preflight events may omit
    # action_id" rule would be wrong in both directions: policy_reloaded,
    # payload_rejected_unsafe and legacy_ledger_migrated legitimately have no
    # action, while governance-chain events must never be written without one.
    violation = linkage_violation(
        event_type,
        action_id=action_id,
        decision_id=decision_id,
        escalation_id=escalation_id,
        execution_id=execution_id,
    )
    if violation is not None:
        raise DatabaseError(violation)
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
        execution_id=execution_id,
        decision=decision,
        triggered_rules_json=triggered_rules_json,
        risk_scores_json=risk_scores_json,
        blast_radius_json=blast_radius_json,
        human_review_json=human_review_json,
        metadata_json=metadata_json,
    )


# The audit_log column set depends on the schema generation: execution_id and
# hash_protocol_version arrive with migration 016. The writer adapts rather than
# assuming, so it stays correct against a database that has not reached 016 yet
# (partially-migrated states are exercised by the migration-history tests, and a
# forward-migrating deployment passes through them). The protocol version stays
# EXPLICIT: absence of the columns IS what makes a row v1.
def _audit_columns(conn: sqlite3.Connection) -> frozenset[str]:
    """Return audit_log's current column names.

    Deliberately uncached. sqlite3.Connection supports neither weak references
    nor attribute assignment, so the only available cache keys are id()-based —
    and an id reused after a connection is garbage-collected would hand a fresh
    connection a stale schema view. PRAGMA table_info reads SQLite's in-memory
    schema, so the per-insert cost is a prepared-statement execution against
    cached metadata, not a disk read.
    """
    return frozenset(
        row[1] for row in conn.execute("PRAGMA table_info(audit_log)").fetchall()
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
    execution_id: str | None = None,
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

    columns = _audit_columns(conn)
    # A pre-016 audit_log has neither column, and a row written into it IS a
    # protocol-1 row — so the schema generation selects the version, and the
    # hashed field list can never disagree with what is stored.
    linked = "execution_id" in columns
    versioned = "hash_protocol_version" in columns
    version = HASH_PROTOCOL_VERSION if (linked and versioned) else 1
    if execution_id is not None and not linked:
        raise DatabaseError(
            "execution_id linkage requires migration "
            "016_audit_events_and_execution_link"
        )

    previous_hash = get_latest_audit_hash(conn)
    # The version is passed explicitly, never inferred from the dict, so the
    # hashed field list and the stored hash_protocol_version always agree.
    canonical = canonicalize_audit_row({
        "audit_id": audit_id,
        "action_id": action_id,
        "decision_id": decision_id,
        "escalation_id": escalation_id,
        "execution_id": execution_id,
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
    }, version=version)
    entry_hash = compute_entry_hash(canonical, previous_hash)

    names = [
        "audit_id", "action_id", "decision_id", "escalation_id",
        "event_type", "actor_type", "actor_id",
        "decision", "triggered_rules_json", "risk_scores_json",
        "blast_radius_json", "human_review_json", "metadata_json",
        "previous_hash", "entry_hash", "created_at",
    ]
    values: list[Any] = [
        audit_id, action_id, decision_id, escalation_id,
        event_type, actor_type, actor_id,
        decision, triggered_rules_json, risk_scores_json,
        blast_radius_json, human_review_json, metadata_json,
        previous_hash, entry_hash, created_at,
    ]
    if linked:
        names.append("execution_id")
        values.append(execution_id)
    if versioned:
        names.append("hash_protocol_version")
        values.append(version)

    # Column list is built from a fixed allowlist above, never from caller input.
    conn.execute(
        f"INSERT INTO audit_log ({', '.join(names)}) "  # nosec B608 - fixed names
        f"VALUES ({', '.join('?' * len(names))})",
        tuple(values),
    )
    return audit_id
