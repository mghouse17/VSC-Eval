"""Higher-level DatabaseService over the Voscus Core store primitives."""

from __future__ import annotations

import json
import logging
import math
import sqlite3
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

_log = logging.getLogger(__name__)

from voscus.db.audit_hash import canonicalize_audit_row, compute_entry_hash
from voscus.db.errors import (
    ApprovalAlreadyResolvedError,
    ApprovalNotFoundError,
    ApprovalValidationError,
)
from voscus.db.store import (
    DatabaseError,
    EscalationNotPendingError,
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

_MAX_REASON_LENGTH = 2000
_MAX_REVIEWER_LENGTH = 320
_MAX_APPROVALS_LIST_LIMIT = 1000
_APPROVAL_OUTCOMES: frozenset[str] = frozenset({"approved", "rejected"})

_JOINED_APPROVAL_SELECT = """
    SELECT e.escalation_id, e.decision_id, e.role, e.urgency,
           e.status, e.created_at, e.resolved_at,
           d.decision, d.policy_version, d.risk_scores_json,
           a.action_id, a.action_type, a.agent_id
    FROM escalations e
    JOIN decisions d ON e.decision_id = d.decision_id
    JOIN actions a ON d.action_id = a.action_id
    WHERE e.escalation_id = ?
"""


def _overall_risk_from_json(risk_scores_json: str) -> float | None:
    """Fail-closed decode of the persisted overall_risk value.

    json.loads accepts NaN/Infinity/-Infinity by default (a non-standard
    extension), so a corrupted stored value could otherwise parse to a
    "valid" float undetected — math.isfinite() plus the canonical [0, 1]
    range check close that gap.
    """
    try:
        decoded = json.loads(risk_scores_json)
    except (TypeError, json.JSONDecodeError) as exc:
        raise DatabaseError("Stored risk scores are invalid") from exc
    if not isinstance(decoded, dict):
        raise DatabaseError("Stored risk scores are invalid")
    value = decoded.get("overall_risk")
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise DatabaseError("Stored overall risk is invalid")
    numeric_value = float(value)
    if not math.isfinite(numeric_value) or not 0.0 <= numeric_value <= 1.0:
        raise DatabaseError("Stored overall risk is invalid")
    return numeric_value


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

    def resolve_approval(  # pylint: disable=too-many-branches,too-many-statements
        self,
        *,
        approval_id: str,
        outcome: str,
        reason: str,
        reviewed_by: str | None = None,
    ) -> dict[str, Any]:
        """Resolve a pending ESCALATE approval (voscus approvals approve/reject).

        approval_id is the escalation_id, canonicalized to a UUID. outcome must
        be "approved" or "rejected". reason is required; reviewed_by is an
        optional, self-asserted audit label — this service has no identity
        verification mechanism, so reviewed_by is never treated as an
        authenticated identity.

        The conditional UPDATE inside resolve_escalation() is the sole arbiter
        of a resolution race: no busy-timeout/retry logic is added, and a
        losing concurrent caller receives an approval-domain result
        (ApprovalAlreadyResolvedError), not a raw database error.

        Everything after the conditional UPDATE succeeds runs inside the SAME
        transaction and is fail-closed: any inconsistency between what was
        requested and what was actually persisted rolls back the status
        transition too. A resolution whose own audit event cannot be fully
        verified is not considered to have succeeded at all.
        """
        approval_id = approval_id.strip() if isinstance(approval_id, str) else ""
        if not approval_id:
            raise ApprovalValidationError("approval_id must not be empty")
        try:
            approval_id = str(UUID(approval_id))
        except ValueError:
            raise ApprovalValidationError("approval_id must be a valid UUID") from None

        if not isinstance(outcome, str) or outcome not in _APPROVAL_OUTCOMES:
            raise ApprovalValidationError(
                f"outcome must be one of {sorted(_APPROVAL_OUTCOMES)!r}"
            )
        if not isinstance(reason, str) or not reason.strip():
            raise ApprovalValidationError("reason must not be empty")
        reason = reason.strip()
        if len(reason) > _MAX_REASON_LENGTH:
            raise ApprovalValidationError(
                f"reason must not exceed {_MAX_REASON_LENGTH} characters"
            )
        if reviewed_by is not None:
            if not isinstance(reviewed_by, str) or not reviewed_by.strip():
                raise ApprovalValidationError("reviewed_by must be a non-empty string or None")
            reviewed_by = reviewed_by.strip()
            if len(reviewed_by) > _MAX_REVIEWER_LENGTH:
                raise ApprovalValidationError(
                    f"reviewed_by must not exceed {_MAX_REVIEWER_LENGTH} characters"
                )

        with self._conn:
            try:
                audit_id = resolve_escalation(
                    self._conn,
                    approval_id,
                    status=outcome,
                    human_review={
                        "reviewer": reviewed_by,
                        "decision": outcome,
                        "feedback": reason,
                        "reviewer_identity_source": "cli_self_asserted",
                    },
                )
            except EscalationNotPendingError:
                row = self._conn.execute(
                    "SELECT status FROM escalations WHERE escalation_id = ?",
                    (approval_id,),
                ).fetchone()
                if row is None:
                    raise ApprovalNotFoundError(f"approval {approval_id!r} not found") from None
                if row["status"] not in _APPROVAL_OUTCOMES:
                    raise DatabaseError("Stored approval status is invalid") from None
                raise ApprovalAlreadyResolvedError(
                    f"approval {approval_id!r} is already resolved"
                ) from None

            # Everything below is inside the SAME open transaction as the status
            # UPDATE + audit INSERT above. Any failure rolls back the status
            # transition too: a resolution whose own audit event cannot be
            # fully verified is not considered to have succeeded.
            if audit_id is None:
                raise DatabaseError("Resolved approval did not produce an audit record")

            row = self._conn.execute(_JOINED_APPROVAL_SELECT, (approval_id,)).fetchone()
            if row is None:
                raise DatabaseError("Resolved approval record could not be loaded")
            if row["decision"] != "ESCALATE":
                raise DatabaseError("Resolved approval is linked to an invalid decision")
            if row["status"] != outcome:
                raise DatabaseError("Resolved approval status is inconsistent")
            if row["resolved_at"] is None:
                raise DatabaseError("Resolved approval timestamp is missing")

            audit_row = self._conn.execute(
                "SELECT audit_id, event_type, actor_type, actor_id, decision_id,"
                " action_id, escalation_id, decision, triggered_rules_json,"
                " risk_scores_json, blast_radius_json, human_review_json,"
                " metadata_json, created_at, previous_hash, entry_hash"
                " FROM audit_log WHERE audit_id = ?",
                (audit_id,),
            ).fetchone()
            if audit_row is None:
                raise DatabaseError("Resolved approval audit record could not be loaded")
            if audit_row["event_type"] != "escalation_resolved":
                raise DatabaseError("Resolved approval audit event type is unexpected")
            if audit_row["decision"] != row["decision"]:
                raise DatabaseError("Resolved approval audit decision is inconsistent")
            expected_actor_id = reviewed_by or "unknown"
            if audit_row["actor_type"] != "human":
                raise DatabaseError("Resolved approval audit actor type is inconsistent")
            if audit_row["actor_id"] != expected_actor_id:
                raise DatabaseError("Resolved approval audit actor is inconsistent")
            if (
                audit_row["decision_id"] != row["decision_id"]
                or audit_row["action_id"] != row["action_id"]
                or audit_row["escalation_id"] != approval_id
            ):
                raise DatabaseError("Resolved approval audit linkage is inconsistent")

            try:
                human_review = json.loads(audit_row["human_review_json"])
            except (TypeError, json.JSONDecodeError) as exc:
                raise DatabaseError("Resolved approval audit data is invalid") from exc
            if not isinstance(human_review, dict):
                raise DatabaseError("Resolved approval audit data is invalid")
            if human_review.get("decision") != outcome:
                raise DatabaseError("Resolved approval audit outcome is inconsistent")
            if human_review.get("feedback") != reason:
                raise DatabaseError("Resolved approval audit reason is inconsistent")
            if human_review.get("reviewer") != reviewed_by:
                raise DatabaseError("Resolved approval audit reviewer is inconsistent")
            if human_review.get("reviewer_identity_source") != "cli_self_asserted":
                raise DatabaseError("Resolved approval audit provenance tag is inconsistent")

            if audit_row["entry_hash"] is None or audit_row["previous_hash"] is None:
                raise DatabaseError(
                    "Resolved approval audit entry is missing its hash-chain fields"
                )
            expected_entry_hash = compute_entry_hash(
                canonicalize_audit_row(dict(audit_row)), audit_row["previous_hash"]
            )
            if expected_entry_hash != audit_row["entry_hash"]:
                raise DatabaseError("Resolved approval audit entry hash is inconsistent")

            record = dict(row)
            record["overall_risk"] = _overall_risk_from_json(record.pop("risk_scores_json"))
            record["reason"] = human_review.get("feedback")
            record["reviewed_by"] = human_review.get("reviewer")
            record["review_outcome"] = human_review.get("decision")

        return record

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

    def list_pending_approvals(self, *, limit: int = 100) -> list[dict[str, Any]]:
        """Richer pending-approval listing for `voscus approvals list`.

        Unlike get_pending_approvals(), each record includes the linked
        decision/action context and a decoded overall_risk. Fails closed if
        a pending escalation is linked to anything other than an ESCALATE
        decision — that combination should never occur through normal
        application writes and indicates database damage or tampering.
        """
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= _MAX_APPROVALS_LIST_LIMIT
        ):
            raise ApprovalValidationError(
                f"limit must be an integer between 1 and {_MAX_APPROVALS_LIST_LIMIT}, got {limit!r}"
            )
        rows = self._conn.execute(
            """
            SELECT e.escalation_id, e.decision_id, e.role, e.urgency,
                   e.status, e.created_at, e.resolved_at,
                   d.decision, d.policy_version, d.risk_scores_json,
                   a.action_id, a.action_type, a.agent_id
            FROM escalations e
            JOIN decisions d ON e.decision_id = d.decision_id
            JOIN actions a ON d.action_id = a.action_id
            WHERE e.status = 'pending'
            ORDER BY e.created_at ASC, e.escalation_id ASC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        results = []
        for row in rows:
            record = dict(row)
            if record["decision"] != "ESCALATE":
                raise DatabaseError("Pending approval is linked to an invalid decision")
            record["overall_risk"] = _overall_risk_from_json(record.pop("risk_scores_json"))
            results.append(record)
        return results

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
