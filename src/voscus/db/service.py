"""Higher-level DatabaseService over the Voscus Core store primitives."""

from __future__ import annotations

import sqlite3
from typing import Any

from voscus.db.store import (
    DatabaseError,
    create_escalation,
    record_action,
    record_decision,
    resolve_escalation,
)
from voscus.engine.action_schema import Action
from voscus.engine.decision_engine import DecisionResult
from voscus.engine.explanation_engine import Explanation

_AUDIT_FILTER_COLUMNS: frozenset[str] = frozenset(
    {"action_id", "decision_id", "escalation_id", "event_type", "actor_id"}
)


class DatabaseService:
    """Workflow-level API over the SQLite store primitives.

    Owns transaction boundaries for all write operations. Read operations
    run without a transaction (SQLite guarantees a consistent snapshot
    within a single SELECT).
    """

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    # ------------------------------------------------------------------
    # Write methods
    # ------------------------------------------------------------------

    def log_action(self, action: Action) -> str:
        with self._conn:
            return record_action(self._conn, action)

    def log_decision(
        self,
        action_id: str,
        decision_result: DecisionResult,
        explanation: Explanation | None = None,
    ) -> str:
        with self._conn:
            return record_decision(self._conn, action_id, decision_result, explanation)

    def log_escalation(self, decision_id: str, role: str, urgency: str) -> str:
        with self._conn:
            return create_escalation(self._conn, decision_id, role, urgency)

    def approve_action(
        self,
        decision_id: str,
        human_id: str,
        feedback: str | None = None,
    ) -> bool:
        if not isinstance(human_id, str) or not human_id.strip():
            raise DatabaseError("human_id must be a non-empty string")
        with self._conn:
            row = self._conn.execute(
                "SELECT escalation_id FROM escalations"
                " WHERE decision_id = ? AND status = 'pending'",
                (decision_id,),
            ).fetchone()
            if row is None:
                return False
            resolve_escalation(
                self._conn,
                row["escalation_id"],
                status="approved",
                human_review={
                    "reviewer": human_id,
                    "decision": "approved",
                    "feedback": feedback,
                },
            )
            return True

    def reject_action(
        self,
        decision_id: str,
        human_id: str,
        feedback: str | None = None,
    ) -> bool:
        if not isinstance(human_id, str) or not human_id.strip():
            raise DatabaseError("human_id must be a non-empty string")
        with self._conn:
            row = self._conn.execute(
                "SELECT escalation_id FROM escalations"
                " WHERE decision_id = ? AND status = 'pending'",
                (decision_id,),
            ).fetchone()
            if row is None:
                return False
            resolve_escalation(
                self._conn,
                row["escalation_id"],
                status="rejected",
                human_review={
                    "reviewer": human_id,
                    "decision": "rejected",
                    "feedback": feedback,
                },
            )
            return True

    # ------------------------------------------------------------------
    # Read methods
    # ------------------------------------------------------------------

    def get_pending_approvals(self) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT escalation_id, decision_id, role, urgency, created_at
            FROM escalations
            WHERE status = 'pending'
            ORDER BY created_at ASC, escalation_id ASC
            """
        ).fetchall()
        return [dict(row) for row in rows]

    def get_audit_trail(self, filters: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        if filters is None:
            filters = {}

        unknown = set(filters.keys()) - (_AUDIT_FILTER_COLUMNS | {"limit"})
        if unknown:
            raise DatabaseError(f"Unknown audit_trail filter keys: {sorted(unknown)!r}")

        limit = filters.get("limit")
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
                raise DatabaseError(
                    f"limit must be a positive integer, got {limit!r}"
                )

        where_clauses: list[str] = []
        params: list[Any] = []
        for col in sorted(_AUDIT_FILTER_COLUMNS):
            if col in filters:
                where_clauses.append(f"{col} = ?")
                params.append(filters[col])

        sql = "SELECT * FROM audit_log"
        if where_clauses:
            sql += " WHERE " + " AND ".join(where_clauses)
        sql += " ORDER BY created_at ASC, audit_id ASC"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(limit)

        rows = self._conn.execute(sql, params).fetchall()
        return [dict(row) for row in rows]
