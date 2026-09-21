"""Higher-level DatabaseService over the Voscus Core store primitives."""
# pylint: disable=too-many-lines

from __future__ import annotations

import json
import logging
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from voscus.db.audit_hash import (
    AuditChainVerificationResult,
    canonicalize_audit_row,
    compute_entry_hash,
)
from voscus.db.audit_hash import verify_audit_chain as _verify_audit_chain
from voscus.db.errors import (
    ApprovalAlreadyResolvedError,
    ApprovalExpiredError,
    ApprovalNotFoundError,
    ApprovalValidationError,
    AuditValidationError,
)
from voscus.db.store import (
    DatabaseError,
    EscalationNotPendingError,
    append_audit_event,
    create_escalation,
    expire_escalation_if_due,
    record_action,
    record_decision,
    resolve_escalation,
)
from voscus.db.listing import NORMALIZED_INSTANT
from voscus.domain.risk import (
    InvalidStoredRiskError,
    overall_risk_from_decoded,
    parse_overall_risk,
)
from voscus.db.txn import unit_of_work
from voscus.engine.action_schema import Action
from voscus.engine.decision_engine import DecisionResult
from voscus.engine.explanation_engine import Explanation
from voscus.engine.orchestrator import EvaluationResult
from voscus.engine.types import ALLOWED_ACTION_TYPES, FinalDecision

_log = logging.getLogger(__name__)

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
# Resolution outcomes an operator can request through resolve_approval. Cancel
# reuses the same audited CAS path as approve/reject (no new audit type); the store
# CAS (_VALID_RESOLVE_STATUS) accepts these three. EXPIRED is never operator-requested
# — it is only produced by the lazy expiry sweep.
_RESOLUTION_OUTCOMES: frozenset[str] = frozenset({"approved", "rejected", "cancelled"})
# The full terminal vocabulary, for classifying an already-resolved row.
_TERMINAL_STATUSES: frozenset[str] = frozenset(
    {"approved", "rejected", "cancelled", "expired"}
)
# Valid values for the list endpoint's status filter (terminal set + pending).
_APPROVAL_LIST_STATUSES: frozenset[str] = _TERMINAL_STATUSES | {"pending"}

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

_MAX_AGENT_ID_LENGTH = 320
_MAX_AUDIT_LIST_LIMIT = 1000
_VALID_AUDIT_DECISIONS: frozenset[str] = frozenset(d.value for d in FinalDecision)

_AUDIT_LOG_SELECT = """
    SELECT al.audit_id, al.event_type, al.actor_type, al.actor_id,
           al.action_id, al.decision_id, al.escalation_id,
           al.decision AS audit_decision,
           al.risk_scores_json AS audit_risk_scores_json,
           al.triggered_rules_json AS audit_triggered_rules_json,
           al.human_review_json, al.created_at,
           a.agent_id, a.action_type, a.action_id AS joined_action_id,
           d.decision AS joined_decision, d.policy_version,
           d.risk_scores_json AS joined_risk_scores_json,
           d.triggered_rules_json AS joined_triggered_rules_json,
           d.decision_id AS joined_decision_id, d.action_id AS decision_action_id
    FROM audit_log al
    LEFT JOIN actions a ON al.action_id = a.action_id
    LEFT JOIN decisions d ON al.decision_id = d.decision_id
"""


def _overall_risk_from_decoded(decoded: dict[str, Any]) -> float | None:
    """Validate+extract overall_risk from an ALREADY-DECODED risk-scores dict.

    The rule itself now lives in :mod:`voscus.domain.risk`, so the Chunk C read
    model applies the SAME validation rather than a second copy of it -- a drift
    between two copies would not raise, it would silently classify a corrupt
    value into a risk band.

    The name and the ``DatabaseError`` type are kept: several callers in this
    module already catch that type, and translating here makes the extraction a
    move rather than a change of contract.
    """
    try:
        return overall_risk_from_decoded(decoded)
    except InvalidStoredRiskError as exc:
        raise DatabaseError(str(exc)) from exc


def _overall_risk_from_json(risk_scores_json: str) -> float | None:
    """Fail-closed decode of the persisted overall_risk value.

    See :func:`_overall_risk_from_decoded` on why this delegates.
    """
    try:
        return parse_overall_risk(risk_scores_json)
    except InvalidStoredRiskError as exc:
        raise DatabaseError(str(exc)) from exc


def _decode_stored_json_object(value: str | None, *, error_message: str) -> dict[str, Any] | None:
    """Fail-closed decode of a stored JSON object column, or None if the
    column itself is NULL. Used to compare audit-native vs joined risk
    snapshots on DECODED content, not raw text — a historical/migrated row
    with identical content but different whitespace or key order is not
    corruption."""
    if value is None:
        return None
    try:
        decoded = json.loads(value)
    except (TypeError, json.JSONDecodeError) as exc:
        raise DatabaseError(error_message) from exc
    if not isinstance(decoded, dict):
        raise DatabaseError(error_message)
    return decoded


def _decode_rules_snapshot(triggered_rules_json: str | None) -> list[Any] | None:
    """Fail-closed decode of a stored matched-rules JSON column into its
    RAW list structure — no ID normalization. Used to compare COMPLETE
    audit-native vs joined snapshots: two snapshots can normalize to the
    same rule-ID list (via _rule_ids_for_display) while disagreeing on
    other recorded fields (e.g. a rule's "effect"), and that disagreement
    must still be caught — comparing post-normalization IDs would miss it.
    """
    if triggered_rules_json is None:
        return None
    try:
        decoded = json.loads(triggered_rules_json)
    except (TypeError, json.JSONDecodeError) as exc:
        raise DatabaseError("Stored matched rules are invalid") from exc
    if not isinstance(decoded, list):
        raise DatabaseError("Stored matched rules are invalid")
    return decoded


def _rule_ids_for_display(decoded: list[Any]) -> list[str]:
    """Normalize an ALREADY-DECODED rules snapshot to a stable list of
    rule-id strings for table/JSON display."""
    rules: list[str] = []
    for item in decoded:
        if isinstance(item, str):
            rules.append(item)
        elif isinstance(item, dict) and isinstance(item.get("id"), str):
            rules.append(item["id"])
        else:
            raise DatabaseError("Stored matched rules are invalid")
    return rules


_VALID_REVIEW_OUTCOMES: frozenset[str] = frozenset({"approved", "rejected"})
_SUPPORTED_STORED_IDENTITY_SOURCES: frozenset[str] = frozenset({
    "api_authenticated", "api_shared_credential", "cli_self_asserted",
})


def _string_or_none(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise DatabaseError("Stored human review field is invalid")
    return value


def _human_review_from_json(human_review_json: str | None) -> dict[str, Any] | None:
    """Fail-closed decode + structural normalization of human_review_json.

    Accepts BOTH the legacy approve_action/reject_action shape
    ({"human_id", "decision", "feedback"}) and the current
    resolve_approval() shape ({"reviewer", "decision", "feedback",
    "reviewer_identity_source"}). Returns one normalized shape:
    {"outcome", "reviewed_by", "reviewer_identity_source", "reason"}.
    """
    if human_review_json is None:
        return None
    try:
        decoded = json.loads(human_review_json)
    except (TypeError, json.JSONDecodeError) as exc:
        raise DatabaseError("Stored human review data is invalid") from exc
    if not isinstance(decoded, dict):
        raise DatabaseError("Stored human review data is invalid")

    outcome = decoded.get("decision")
    # isinstance() FIRST: `x not in frozenset` raises TypeError for an
    # unhashable x (a list/dict), which would otherwise escape this
    # function as the wrong exception type instead of a controlled
    # DatabaseError.
    if not isinstance(outcome, str) or outcome not in _VALID_REVIEW_OUTCOMES:
        raise DatabaseError("Stored human review outcome is invalid")

    # Only two shapes are ever actually written — legacy (human_id, no
    # reviewer_identity_source) and current (reviewer AND
    # reviewer_identity_source together, resolve_approval() sets both in
    # one dict literal). Anything structurally between the two shapes is
    # impossible through any verified write path; validate explicitly
    # before extracting fields rather than leniently accepting a hybrid.
    has_source = "reviewer_identity_source" in decoded
    if has_source:
        if "reviewer" not in decoded:  # key must exist; a None VALUE is fine
            raise DatabaseError("Stored current human review is invalid")
        if "human_id" in decoded:
            raise DatabaseError("Stored human review shapes are mixed")
    elif "reviewer" in decoded:
        raise DatabaseError("Stored current human review is incomplete")

    reviewed_by = (
        _string_or_none(decoded.get("reviewer")) if has_source
        else _string_or_none(decoded.get("human_id"))
    )

    reason = _string_or_none(decoded.get("feedback"))

    if has_source:
        identity_source = decoded["reviewer_identity_source"]
        if (
            not isinstance(identity_source, str)
            or identity_source not in _SUPPORTED_STORED_IDENTITY_SOURCES
        ):
            raise DatabaseError("Stored reviewer identity source is invalid")
        # NOTE: deliberately no "identity_source == cli_self_asserted implies
        # reviewed_by is not None" check — resolve_approval() sets this
        # literal value unconditionally, so reviewer: null + cli_self_asserted
        # is real, valid data (a resolution made without --reviewed-by).
    elif reviewed_by is not None:
        identity_source = "legacy_unspecified"  # a reviewer WAS given; provenance wasn't
    else:
        identity_source = "not_provided"

    return {
        "outcome": outcome,
        "reviewed_by": reviewed_by,
        "reviewer_identity_source": identity_source,
        "reason": reason,
    }


class DatabaseService:
    """Workflow-level API over the SQLite store primitives.

    Owns transaction boundaries for all write operations. Read operations
    run without a transaction (SQLite guarantees a consistent snapshot
    within a single SELECT).

    Every write operation emits a corresponding audit event within the same
    transaction, guaranteeing atomicity: either both the primary row and the
    audit event are committed, or neither is.
    """

    def __init__(
        self, conn: sqlite3.Connection, *, approval_ttl_seconds: int | None = None
    ) -> None:
        self._conn: sqlite3.Connection | None = conn
        # Opt-in approval TTL (see Config.VOSCUS_APPROVAL_TTL_SECONDS). None => the
        # escalation INSERT is unchanged and approvals never expire (default).
        if approval_ttl_seconds is not None and (
            isinstance(approval_ttl_seconds, bool) or approval_ttl_seconds < 1
        ):
            raise ValueError("approval_ttl_seconds must be a positive integer or None")
        self._approval_ttl_seconds = approval_ttl_seconds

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

    @contextmanager
    def read_snapshot(self):
        """Wrap a block of read-only calls in one explicit transaction so
        they observe the same database snapshot.

        Plain autocommit SELECTs give no such guarantee across separate
        calls — sqlite3's implicit transaction handling only wraps DML
        (INSERT/UPDATE/DELETE/REPLACE), never bare SELECTs. This matters
        for callers combining verify_audit_chain() with
        list_audit_entries(): without an explicit shared transaction, a
        concurrent writer could commit between the two calls.

        Always rolls back (never commits) — this is for reads only;
        rollback is what cleanly releases the read transaction's lock.
        """
        self._conn.execute("BEGIN")
        try:
            yield
        finally:
            self._conn.rollback()

    # ------------------------------------------------------------------
    # Write methods
    # ------------------------------------------------------------------

    def persist_evaluation(
        self,
        action: Action,
        evaluation: EvaluationResult,
        request_id: str | None = None,
        *,
        initiated_by: str | None = None,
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
        with unit_of_work(self._conn):
            action_id = record_action(self._conn, action, initiated_by=initiated_by)
            action_meta: dict[str, Any] = {
                "audit_schema_version": "1.0",
                "request_id": request_id,
                "policy_version": decision_result.policy_version,
                "action": action.to_dict(),
                # Snapshot, not a second authority: actions.initiated_by is
                # authoritative. Written here from the SAME value in the SAME
                # transaction, so the two can never legitimately disagree --
                # and load_canonical_action treats disagreement as corruption
                # rather than picking a winner (docs/phase2-scope.md 10.4).
                "initiated_by": initiated_by,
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
                # policy_version binds the approval to the policy the decision
                # was made under, so an approval granted under one policy cannot
                # be spent under another (audit Gate 1 item 2).
                escalation_id = create_escalation(
                    self._conn, decision_id, role="admin", urgency=urgency,
                    ttl_seconds=self._approval_ttl_seconds,
                    policy_version=decision_result.policy_version,
                )
            return action_id, decision_id, escalation_id

    def log_action(self, action: Action) -> str:
        """Persist a governance action in its own transaction.

        Lower-level primitive — not atomic with log_decision or log_escalation.
        Prefer persist_evaluation() for route persistence.
        """
        with unit_of_work(self._conn):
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
        with unit_of_work(self._conn):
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
        with unit_of_work(self._conn):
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

    def verify_audit_chain(self) -> AuditChainVerificationResult:
        """Run a full hash-chain verification pass over the audit log.

        Delegates to voscus.db.audit_hash.verify_audit_chain (imported at module
        top as _verify_audit_chain — this method name shadows the function).
        Legacy rows with NULL entry_hash are skipped (pre-migration 005).
        """
        return _verify_audit_chain(self._conn)

    def log_escalation(self, decision_id: str, role: str, urgency: str) -> str:
        """Persist a pending escalation in its own transaction.

        Lower-level primitive — not atomic with log_action or log_decision.
        Prefer persist_evaluation() for route persistence.
        """
        with unit_of_work(self._conn):
            return create_escalation(
                self._conn, decision_id, role, urgency,
                ttl_seconds=self._approval_ttl_seconds,
            )

    def approve_action(
        self,
        decision_id: str,
        human_id: str,
        feedback: str | None = None,
    ) -> bool:
        if not isinstance(human_id, str) or not human_id.strip():
            raise DatabaseError("human_id must be a non-empty string")
        with unit_of_work(self._conn):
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
        with unit_of_work(self._conn):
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

    def resolve_approval(  # pylint: disable=too-many-branches,too-many-statements,too-many-arguments
        self,
        *,
        approval_id: str,
        outcome: str,
        reason: str,
        reviewed_by: str | None = None,
        identity_source: str = "cli_self_asserted",
    ) -> dict[str, Any]:
        """Resolve a pending ESCALATE approval (approve / reject / cancel).

        approval_id is the escalation_id, canonicalized to a UUID. outcome must
        be one of "approved", "rejected", "cancelled". reason is required;
        reviewed_by is an optional, self-asserted audit label — this service has no
        identity verification mechanism, so reviewed_by is never treated as an
        authenticated identity. identity_source records where the (self-asserted)
        resolution came from ("cli_self_asserted" for the CLI, "api_self_asserted"
        for the operator HTTP API) and is written into and verified against the
        audit event.

        Opt-in expiry is enforced here: a due approval is lazily transitioned to
        'expired' (same transaction) before resolution, so an expired approval can
        never be approved/rejected/cancelled — it raises ApprovalExpiredError.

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

        if not isinstance(outcome, str) or outcome not in _RESOLUTION_OUTCOMES:
            raise ApprovalValidationError(
                f"outcome must be one of {sorted(_RESOLUTION_OUTCOMES)!r}"
            )
        if not isinstance(identity_source, str) or not identity_source.strip():
            raise ApprovalValidationError("identity_source must be a non-empty string")
        identity_source = identity_source.strip()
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

        # Lazy expiry (opt-in) runs in its OWN transaction FIRST so that expiring a due
        # approval persists even though the resolution below then fails closed (raising
        # inside the resolution transaction would roll the expiry back). No-op when TTL
        # is unset / not due. The store CAS keeps expire-vs-resolve single-winner.
        with unit_of_work(self._conn):
            expire_escalation_if_due(self._conn, approval_id)
        with unit_of_work(self._conn):
            try:
                audit_id = resolve_escalation(
                    self._conn,
                    approval_id,
                    status=outcome,
                    human_review={
                        "reviewer": reviewed_by,
                        "decision": outcome,
                        "feedback": reason,
                        "reviewer_identity_source": identity_source,
                    },
                )
            except EscalationNotPendingError:
                row = self._conn.execute(
                    "SELECT status FROM escalations WHERE escalation_id = ?",
                    (approval_id,),
                ).fetchone()
                if row is None:
                    raise ApprovalNotFoundError(f"approval {approval_id!r} not found") from None
                current = row["status"]
                if current == "expired":
                    raise ApprovalExpiredError(
                        f"approval {approval_id!r} has expired"
                    ) from None
                if current not in _TERMINAL_STATUSES:
                    raise DatabaseError("Stored approval status is invalid") from None
                raise ApprovalAlreadyResolvedError(
                    f"approval {approval_id!r} is already resolved", status=current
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

            # Every column the hash covers must be selected, plus
            # hash_protocol_version so canonicalize_audit_row() dispatches on the
            # SAME field list the row was written with. Omitting execution_id or
            # the version would silently canonicalize a v2 row under v1 and fail
            # the read-back check below on a perfectly valid row.
            audit_row = self._conn.execute(
                "SELECT audit_id, event_type, actor_type, actor_id, decision_id,"
                " action_id, escalation_id, execution_id, decision,"
                " triggered_rules_json, risk_scores_json, blast_radius_json,"
                " human_review_json, metadata_json, created_at, previous_hash,"
                " entry_hash, hash_protocol_version"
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
            if human_review.get("reviewer_identity_source") != identity_source:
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

    def sweep_approval_expiry(self, approval_id: str) -> bool:
        """Lazily expire one approval if its TTL has passed (CAS, audited).

        Returns True iff this call performed the expiry transition. A no-op (returns
        False) when TTL is disabled, the approval is not due, is already terminal, or
        the id is unknown/invalid. Applied by the GET/detail read paths so an operator
        never sees a due approval as still actionable.
        """
        if not isinstance(approval_id, str) or not approval_id.strip():
            return False
        try:
            canonical = str(UUID(approval_id.strip()))
        except ValueError:
            return False
        with unit_of_work(self._conn):
            return expire_escalation_if_due(self._conn, canonical)

    def list_approvals(  # pylint: disable=too-many-arguments,too-many-locals,too-many-branches
        self,
        *,
        status: str | None = "pending",
        agent: str | None = None,
        action_type: str | None = None,
        decision: str | None = None,
        repository: str | None = None,
        created_after: str | None = None,
        created_before: str | None = None,
        limit: int = 50,
        cursor: tuple[str, str] | None = None,
        as_of: datetime | None = None,
    ) -> tuple[list[dict[str, Any]], tuple[str, str] | None]:
        """Filtered, newest-first, keyset-paginated approval listing.

        **This is a read. It writes nothing.** It previously swept every due
        approval to ``expired`` first -- a write transaction and an audit-chain
        append on every GET, unbounded by ``limit``, and re-run at the top of each
        page. Because ``created_at`` is immutable, a row the sweep moved into an
        ``expired`` result set landed at a position the cursor had already passed
        and was never returned: the read caused its own omission. Expiry is now
        *projected* (see ``voscus.approvals.expiration.effective_status``) and
        materialized only on the authorized mutation paths.

        ``as_of`` pins the instant the pending/expired boundary is evaluated at.
        A traversal passes the same value on every page, so one scan sees one
        consistent boundary; omitted, it defaults to now.

        Returns the joined rows plus an optional next-page cursor
        ``(created_at, escalation_id)``. The route composes the operator-facing
        items (canonical envelope + expiration). Row
        ``reviewer``/``review_outcome``/``reason`` are the live projection columns
        (NULL for resolutions recorded only in the audit log); the detail endpoint
        reconstructs those fully.
        """
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= _MAX_APPROVALS_LIST_LIMIT
        ):
            raise ApprovalValidationError(
                f"limit must be an integer between 1 and {_MAX_APPROVALS_LIST_LIMIT}, got {limit!r}"
            )
        if status is not None and status not in _APPROVAL_LIST_STATUSES:
            raise ApprovalValidationError(
                f"status must be one of {sorted(_APPROVAL_LIST_STATUSES)!r} or omitted"
            )
        now_str = (as_of or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M:%S")

        clauses: list[str] = []
        params: list[Any] = []
        # The status predicate is PROJECTED, not compared to the stored column, so
        # it agrees with what the response body shows. `pending` must exclude a row
        # whose deadline has passed, and `expired` must include it -- otherwise a
        # due approval is either listed as pending or reachable from neither
        # filter. Every other status is stored-only and needs no projection.
        if status == "pending":
            clauses.append(
                "e.status = 'pending' AND (e.expires_at IS NULL "
                "OR datetime(e.expires_at) > datetime(?))"
            )
            params.append(now_str)
        elif status == "expired":
            clauses.append(
                "(e.status = 'expired' OR (e.status = 'pending' "
                "AND e.expires_at IS NOT NULL "
                "AND datetime(e.expires_at) <= datetime(?)))"
            )
            params.append(now_str)
        elif status is not None:
            clauses.append("e.status = ?")
            params.append(status)
        for column, value in (
            ("a.agent_id", agent), ("a.action_type", action_type),
            ("d.decision", decision), ("a.target_resource", repository),
        ):
            if value is not None:
                clauses.append(f"{column} = ?")
                params.append(value)
        # The sort key goes through the SHARED normalization, not datetime().
        #
        # Both order correctly, so this is not a bug fix -- it is what makes
        # migration 042's expression index usable. SQLite matches expression
        # indexes structurally, so an index on strftime(...) is simply never
        # chosen by a query spelled datetime(...), and the listing silently stays
        # a full scan plus a sort. Bounds are normalized through the same
        # expression so neither side of a comparison carries a precision the
        # other cannot express.
        sort_key = NORMALIZED_INSTANT.format(column="e.created_at")
        bound = NORMALIZED_INSTANT.format(column="?")
        if created_after is not None:
            clauses.append(f"{sort_key} >= {bound}")
            params.append(created_after)
        if created_before is not None:
            clauses.append(f"{sort_key} <= {bound}")
            params.append(created_before)
        if cursor is not None:
            cur_created, cur_id = cursor
            clauses.append(
                f"({sort_key} < {bound} "
                f"OR ({sort_key} = {bound} AND e.escalation_id < ?))"
            )
            params.extend([cur_created, cur_created, cur_id])
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = (
            "SELECT e.escalation_id, e.decision_id, e.role, e.urgency, e.status, "
            "e.created_at, e.resolved_at, "
            "e.expires_at, e.project_id, e.reviewer, e.review_outcome, e.reason, "
            "d.decision, a.action_id, a.action_type, a.agent_id, "
            "a.target_system, a.target_resource "
            "FROM escalations e "
            "JOIN decisions d ON e.decision_id = d.decision_id "
            "JOIN actions a ON d.action_id = a.action_id"
            f"{where} ORDER BY {sort_key} DESC, e.escalation_id DESC LIMIT ?"
        )
        params.append(limit + 1)
        rows = [dict(r) for r in self._conn.execute(sql, params).fetchall()]
        next_cursor: tuple[str, str] | None = None
        if len(rows) > limit:
            rows = rows[:limit]
            next_cursor = (rows[-1]["created_at"], rows[-1]["escalation_id"])
        return rows, next_cursor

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

    def list_audit_entries(
        # pylint: disable=too-many-branches,too-many-statements,too-many-arguments,too-many-locals
        self,
        *,
        agent_id: str | None = None,
        action_type: str | None = None,
        decision: str | None = None,
        since: datetime | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Richer, filtered audit-log listing for `voscus audit log`.

        Read-only. Validates every filter (fail-closed); joins to actions/
        decisions for display context; orders by the canonical chain
        sequence (rowid), not the displayed/filterable created_at
        timestamp or the random-UUID audit_id. Prefers the audit-native
        (hash-covered) decision/risk/rules snapshot over the joined
        decisions row when both exist, failing closed on disagreement —
        see the inline comments below for why.
        """
        if agent_id is not None:
            if not isinstance(agent_id, str) or not agent_id.strip():
                raise AuditValidationError("agent_id must be a non-empty string")
            agent_id = agent_id.strip()
            if len(agent_id) > _MAX_AGENT_ID_LENGTH:
                raise AuditValidationError(
                    f"agent_id must not exceed {_MAX_AGENT_ID_LENGTH} characters"
                )
        if action_type is not None and (
            not isinstance(action_type, str) or action_type not in ALLOWED_ACTION_TYPES
        ):
            raise AuditValidationError(
                f"action_type must be one of {sorted(ALLOWED_ACTION_TYPES)!r}"
            )
        if decision is not None and (
            not isinstance(decision, str) or decision not in _VALID_AUDIT_DECISIONS
        ):
            raise AuditValidationError(
                f"decision must be one of {sorted(_VALID_AUDIT_DECISIONS)!r}"
            )
        if since is not None and (
            not isinstance(since, datetime) or since.utcoffset() is None
        ):
            raise AuditValidationError("since must be a timezone-aware datetime")
        if (
            isinstance(limit, bool) or not isinstance(limit, int)
            or not 1 <= limit <= _MAX_AUDIT_LIST_LIMIT
        ):
            raise AuditValidationError(
                f"limit must be an integer between 1 and {_MAX_AUDIT_LIST_LIMIT}"
            )

        where: list[str] = []
        params: list[Any] = []
        if agent_id is not None:
            where.append("a.agent_id = ?")
            params.append(agent_id)
        if action_type is not None:
            where.append("a.action_type = ?")
            params.append(action_type)
        if decision is not None:
            # COALESCE, not plain d.decision: filtering must prefer the same
            # audit-native value the row-processing loop below prefers for
            # display, or a tampered decisions.decision could silently
            # EXCLUDE a row from filtered results instead of it being
            # fetched and correctly flagged as corrupted.
            where.append("COALESCE(al.decision, d.decision) = ?")
            params.append(decision)
        if since is not None:
            where.append("al.created_at >= ?")
            params.append(since.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"))

        sql = _AUDIT_LOG_SELECT
        if where:
            sql += " WHERE " + " AND ".join(where)
        # rowid ALONE, not created_at: created_at is a displayed/filtered
        # field, not the ordering authority — it can be non-monotonic
        # (clock adjustments, imported/backdated data) without that being
        # corruption. rowid is the exact sequence verify_audit_chain()
        # already treats as canonical (ASC there; DESC here for
        # newest-first display) — the only ordering that can't be skewed
        # by a stored timestamp.
        sql += " ORDER BY al.rowid DESC LIMIT ?"
        params.append(limit)

        rows = self._conn.execute(sql, params).fetchall()
        results = []
        for row in rows:
            record = dict(row)
            joined_action_id = record.pop("joined_action_id")
            joined_decision_id = record.pop("joined_decision_id")
            decision_action_id = record.pop("decision_action_id")

            # The LEFT JOINs are required for legitimate sparse events
            # (policy_reloaded has action_id IS NULL; action_recorded has
            # decision_id IS NULL) — but a NON-null audit_log.action_id/
            # decision_id whose join found nothing is a dangling reference,
            # not a sparse event, and must not be silently rendered as
            # "unknown" the same way.
            if record["action_id"] is not None and joined_action_id is None:
                raise DatabaseError("Audit record references a missing action")
            if record["decision_id"] is not None and joined_decision_id is None:
                raise DatabaseError("Audit record references a missing decision")
            if (
                record["action_id"] is not None
                and decision_action_id is not None
                and record["action_id"] != decision_action_id
            ):
                raise DatabaseError("Audit record action/decision linkage is inconsistent")

            # Prefer the audit-native (hash-covered) snapshot over the
            # joined decisions row when both exist; fail closed if they
            # disagree — a decisions row edited directly (it has no
            # immutability trigger, unlike audit_log) would otherwise be
            # silently trusted over the value the hash chain protects.
            # Plain string equality is fine for `decision` (not JSON), but
            # the two JSON columns are compared as DECODED values, not raw
            # text — text comparison would false-positive on a historical/
            # migrated row with identical content but different whitespace
            # or key order, which is not corruption.
            audit_decision = record.pop("audit_decision")
            joined_decision = record.pop("joined_decision")
            if (
                audit_decision is not None
                and joined_decision is not None
                and audit_decision != joined_decision
            ):
                raise DatabaseError("Audit record decision snapshot is inconsistent")
            effective_decision = audit_decision if audit_decision is not None else joined_decision
            if effective_decision is not None and (
                not isinstance(effective_decision, str)
                or effective_decision not in _VALID_AUDIT_DECISIONS
            ):
                # Catches both outright garbage and the legacy
                # "REQUIRE_APPROVAL" string — the app only ever writes a
                # canonical FinalDecision.value ("ESCALATE"), so a literal
                # "REQUIRE_APPROVAL" on disk can only be pre-migration legacy
                # data or corruption (migration 003 backfilled it to "ESCALATE").
                raise DatabaseError("Stored audit decision is invalid")
            record["decision"] = effective_decision

            audit_risk_json = record.pop("audit_risk_scores_json")
            joined_risk_json = record.pop("joined_risk_scores_json")
            audit_risk_obj = _decode_stored_json_object(
                audit_risk_json, error_message="Stored audit risk scores are invalid"
            )
            joined_risk_obj = _decode_stored_json_object(
                joined_risk_json, error_message="Stored decision risk scores are invalid"
            )
            if (
                audit_risk_obj is not None
                and joined_risk_obj is not None
                and audit_risk_obj != joined_risk_obj
            ):
                raise DatabaseError("Audit record risk-score snapshot is inconsistent")
            effective_risk_obj = audit_risk_obj if audit_risk_obj is not None else joined_risk_obj
            record["overall_risk"] = (
                _overall_risk_from_decoded(effective_risk_obj)
                if effective_risk_obj is not None else None
            )

            audit_rules_json = record.pop("audit_triggered_rules_json")
            joined_rules_json = record.pop("joined_triggered_rules_json")
            audit_rules_snapshot = _decode_rules_snapshot(audit_rules_json)
            joined_rules_snapshot = _decode_rules_snapshot(joined_rules_json)
            if (
                audit_rules_snapshot is not None
                and joined_rules_snapshot is not None
                and audit_rules_snapshot != joined_rules_snapshot
            ):
                # Compares the COMPLETE decoded structure, not just the
                # normalized display IDs below — two snapshots with the
                # same rule IDs but a different recorded "effect" (or any
                # other field) must still be caught here.
                raise DatabaseError("Audit record matched-rules snapshot is inconsistent")
            effective_rules_snapshot = (
                audit_rules_snapshot if audit_rules_snapshot is not None else joined_rules_snapshot
            )
            record["rules"] = (
                _rule_ids_for_display(effective_rules_snapshot)
                if effective_rules_snapshot is not None else []
            )

            stored_action_type = record["action_type"]
            if stored_action_type is not None and (
                not isinstance(stored_action_type, str)
                or stored_action_type not in ALLOWED_ACTION_TYPES
            ):
                raise DatabaseError("Stored action type is invalid")

            record["human_review"] = _human_review_from_json(record.pop("human_review_json"))
            results.append(record)
        return results
