"""Higher-level DatabaseService over the Voscus Core store primitives."""

from __future__ import annotations

import logging
import sqlite3
from datetime import datetime, timezone
from typing import Any

_log = logging.getLogger(__name__)

from voscus.db.store import (
    DatabaseError,
    append_audit_event,
    create_escalation,
    record_action,
    record_decision,
    resolve_escalation,
)
from voscus.engine.action_schema import Action
from voscus.engine.decision_engine import DecisionResult
from voscus.engine.explanation_engine import Explanation
from voscus.engine.orchestrator import EvaluationResult
from voscus.engine.types import FinalDecision

_SCOPE_TO_URGENCY: dict[str, str] = {
    "critical": "critical",
    "organization": "high",
    "team": "medium",
    "local": "low",
}

_AUDIT_FILTER_COLUMNS: frozenset[str] = frozenset(
    {"action_id", "decision_id", "escalation_id", "event_type", "actor_id"}
)

_VALID_REVIEW_DECISIONS: frozenset[str] = frozenset({"approved", "rejected"})


class DatabaseService:
    """Workflow-level API over the SQLite store primitives.

    Owns transaction boundaries for all write operations. Read operations
    run without a transaction (SQLite guarantees a consistent snapshot
    within a single SELECT).

    Every write operation emits a corresponding audit event within the same
    transaction, guaranteeing atomicity: either both the primary row and the
    audit event are committed, or neither is.
    """

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn: sqlite3.Connection | None = conn

    # ------------------------------------------------------------------
    # Connection lifecycle
    # ------------------------------------------------------------------

    @property
    def connection(self) -> sqlite3.Connection:
        """Exposed for tests and diagnostics only.

        Application code must use DatabaseService APIs. Bypassing the service
        layer via this property defeats the atomicity guarantee.
        """
        return self._conn

    def close(self) -> None:
        """Close the underlying SQLite connection. Safe to call multiple times."""
        if self._conn is not None:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass
            finally:
                self._conn = None

    # ------------------------------------------------------------------
    # Write methods
    # ------------------------------------------------------------------

    def persist_evaluation(
        self,
        action: Action,
        evaluation: EvaluationResult,
        request_id: str | None = None,
    ) -> tuple[str, str, str | None]:
        """Persist action, decision, audit events, and optional escalation atomically.

        This is the ONLY public API for route persistence. All writes share one
        transaction — either all commit or none do. Routes must not call
        record_action, record_decision, create_escalation, or append_audit_event
        directly.

        Provenance: facts_source is read from evaluation.facts_source — there is
        no separate provenance parameter, so an audit record that contradicts the
        returned result cannot be expressed. Provenance vocabulary validity is
        guaranteed by EvaluationResult.__post_init__; the authenticated-ingress
        and evaluation paths determine which canonical value is appropriate.
        Historical audit rows written before this field existed have no
        facts_source key and remain readable.

        Returns (action_id, decision_id, escalation_id | None).
        """
        if not isinstance(evaluation, EvaluationResult):
            raise DatabaseError(
                f"evaluation must be an EvaluationResult, got {type(evaluation).__name__!r}"
            )
        decision_result = evaluation.decision_result
        blast_radius = evaluation.blast_radius
        explanation = evaluation.explanation
        with self._conn:
            action_id = record_action(self._conn, action)
            action_meta: dict[str, Any] = {
                "audit_schema_version": "1.0",
                "request_id": request_id,
                "policy_version": decision_result.policy_version,
                "action": action.to_dict(),
            }
            append_audit_event(
                self._conn,
                action_id=action_id,
                event_type="action_recorded",
                actor_type="agent",
                actor_id=action.agent_id,
                metadata=action_meta,
            )
            decision_id = record_decision(
                self._conn, action_id, decision_result, explanation
            )
            decision_meta: dict[str, Any] = {
                "audit_schema_version": "1.0",
                "request_id": request_id,
                "policy_version": decision_result.policy_version,
                "policy_decision": decision_result.policy_decision.value,
                "risk_threshold_triggered": decision_result.risk_threshold_triggered,
                "payload_scan_stop_reason": decision_result.payload_scan_stop_reason,
                "facts_source": evaluation.facts_source,
                "reasons": list(decision_result.reasons),
                "explanation": explanation.to_dict(),
            }
            append_audit_event(
                self._conn,
                action_id=action_id,
                event_type="decision_recorded",
                actor_type="system",
                actor_id="voscus",
                decision_id=decision_id,
                decision=decision_result.decision.value,
                triggered_rules=list(decision_result.triggered_rules),
                risk_scores=decision_result.risk_scores.to_dict(),
                blast_radius=decision_result.blast_radius.to_dict(),
                metadata=decision_meta,
            )
            escalation_id: str | None = None
            if decision_result.decision == FinalDecision.ESCALATE:
                urgency = _SCOPE_TO_URGENCY.get(blast_radius.scope)
                if urgency is None:
                    _log.warning(
                        "Unknown blast_radius.scope %r; urgency defaulting to 'high'",
                        blast_radius.scope,
                    )
                    urgency = "high"
                escalation_id = create_escalation(
                    self._conn, decision_id, role="admin", urgency=urgency
                )
            return action_id, decision_id, escalation_id

    def log_action(self, action: Action) -> str:
        """Persist a governance action in its own transaction.

        Lower-level primitive — not atomic with log_decision or log_escalation.
        Prefer persist_evaluation() for route persistence.
        """
        with self._conn:
            action_id = record_action(self._conn, action)
            append_audit_event(
                self._conn,
                action_id=action_id,
                event_type="action_recorded",
                actor_type="agent",
                actor_id=action.agent_id,
                metadata={"audit_schema_version": "1.0", "action": action.to_dict()},
            )
            return action_id

    def log_decision(
        self,
        action_id: str,
        decision_result: DecisionResult,
        explanation: Explanation | None = None,
    ) -> str:
        """Persist a decision in its own transaction.

        Lower-level primitive — not atomic with log_action or log_escalation.
        Prefer persist_evaluation() for route persistence.
        """
        with self._conn:
            decision_id = record_decision(self._conn, action_id, decision_result, explanation)
            meta: dict[str, Any] = {
                "audit_schema_version": "1.0",
                "policy_version": decision_result.policy_version,
                "policy_decision": decision_result.policy_decision.value,
                "risk_threshold_triggered": decision_result.risk_threshold_triggered,
                "payload_scan_stop_reason": decision_result.payload_scan_stop_reason,
                "reasons": list(decision_result.reasons),
            }
            if explanation is not None:
                meta["explanation"] = explanation.to_dict()
            append_audit_event(
                self._conn,
                action_id=action_id,
                event_type="decision_recorded",
                actor_type="system",
                actor_id="voscus",
                decision_id=decision_id,
                decision=decision_result.decision.value,
                triggered_rules=list(decision_result.triggered_rules),
                risk_scores=decision_result.risk_scores.to_dict(),
                blast_radius=decision_result.blast_radius.to_dict(),
                metadata=meta,
            )
            return decision_id

    def log_policy_reloaded(
        self,
        policy_name: str,
        old_policy_version: str,
        new_policy_version: str,
    ) -> str:
        """Append a policy_reloaded audit event in its own transaction.

        action_id is None because policy reloads are not associated with any agent action.
        Returns the generated audit_id.
        """
        with self._conn:
            return append_audit_event(
                self._conn,
                action_id=None,
                event_type="policy_reloaded",
                actor_type="admin",
                actor_id="admin",
                metadata={
                    "audit_schema_version": "1.0",
                    "policy_name": policy_name,
                    "old_policy_version": old_policy_version,
                    "new_policy_version": new_policy_version,
                },
            )

    def verify_audit_chain(self) -> "AuditChainVerificationResult":
        """Run a full hash-chain verification pass over the audit log.

        Delegates to voscus.db.audit_hash.verify_audit_chain.
        Legacy rows with NULL entry_hash are skipped (pre-migration 005).
        """
        from voscus.db.audit_hash import (
            AuditChainVerificationResult,
            verify_audit_chain as _verify,
        )
        return _verify(self._conn)

    def log_escalation(self, decision_id: str, role: str, urgency: str) -> str:
        """Persist a pending escalation in its own transaction.

        Lower-level primitive — not atomic with log_action or log_decision.
        Prefer persist_evaluation() for route persistence.
        """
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
                "SELECT e.escalation_id, d.action_id FROM escalations e"
                " JOIN decisions d ON e.decision_id = d.decision_id"
                " WHERE e.decision_id = ? AND e.status = 'pending'",
                (decision_id,),
            ).fetchone()
            if row is None:
                return False
            resolve_escalation(
                self._conn,
                row["escalation_id"],
                status="approved",
                human_review={"reviewer": human_id, "decision": "approved", "feedback": feedback},
            )
            append_audit_event(
                self._conn,
                action_id=row["action_id"],
                event_type="human_review_recorded",
                actor_type="human",
                actor_id=human_id,
                decision_id=decision_id,
                escalation_id=row["escalation_id"],
                human_review={
                    "audit_schema_version": "1.0",
                    "human_id": human_id,
                    "decision": "approved",
                    "feedback": feedback,
                    "reviewed_at": datetime.now(timezone.utc).isoformat(),
                },
                metadata={"audit_schema_version": "1.0", "status": "approved"},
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
                "SELECT e.escalation_id, d.action_id FROM escalations e"
                " JOIN decisions d ON e.decision_id = d.decision_id"
                " WHERE e.decision_id = ? AND e.status = 'pending'",
                (decision_id,),
            ).fetchone()
            if row is None:
                return False
            resolve_escalation(
                self._conn,
                row["escalation_id"],
                status="rejected",
                human_review={"reviewer": human_id, "decision": "rejected", "feedback": feedback},
            )
            append_audit_event(
                self._conn,
                action_id=row["action_id"],
                event_type="human_review_recorded",
                actor_type="human",
                actor_id=human_id,
                decision_id=decision_id,
                escalation_id=row["escalation_id"],
                human_review={
                    "audit_schema_version": "1.0",
                    "human_id": human_id,
                    "decision": "rejected",
                    "feedback": feedback,
                    "reviewed_at": datetime.now(timezone.utc).isoformat(),
                },
                metadata={"audit_schema_version": "1.0", "status": "rejected"},
            )
            return True

    def log_review(
        self,
        decision_id: str,
        human_id: str,
        decision: str,
        feedback: str | None = None,
    ) -> bool:
        """Resolve a pending escalation with an explicit decision value.

        Returns True if a pending escalation was found and resolved, False otherwise.
        Raises DatabaseError for invalid decision, empty human_id, or non-string feedback.
        """
        if decision not in _VALID_REVIEW_DECISIONS:
            raise DatabaseError(
                f"decision must be 'approved' or 'rejected', got {decision!r}"
            )
        if not isinstance(human_id, str) or not human_id.strip():
            raise DatabaseError("human_id must be a non-empty string")
        if feedback is not None and not isinstance(feedback, str):
            raise DatabaseError("feedback must be a string or None")
        if decision == "approved":
            return self.approve_action(decision_id, human_id=human_id, feedback=feedback)
        return self.reject_action(decision_id, human_id=human_id, feedback=feedback)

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
