"""Deterministic composition of the rich approval-detail response (read-only).

`compose_approval_detail` assembles the operator-facing governance view from
already-persisted records — the approval envelope (`load_approval`), the decision
(`load_decision`), and the `action_recorded` / `decision_recorded` audit metadata —
plus the approval's audit history. It is Flask-independent and performs **no** policy
evaluation, risk recomputation, or writes; it only projects persisted values.

Security: only an explicit allowlist of safe fields is surfaced. Raw `payload.requested`
content (e.g. file bytes, diffs), secret values, tokens, and env-var values are never
included — connector-observed facts are booleans/counts already guaranteed
secret-free, and repository identifiers are pulled by a conservative key allowlist.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

from voscus.domain_model.common import format_utc
from voscus.approvals.expiration import effective_status, expiration_fields
from voscus.approvals.summary import ApprovalSummaryContext, ApprovalSummaryFormatter
from voscus.db.domain_store import load_approval, load_decision

__all__ = ["APPROVAL_DETAIL_SCHEMA_VERSION", "compose_approval_detail"]

# Bumped only on a backwards-incompatible change to the detail payload shape.
APPROVAL_DETAIL_SCHEMA_VERSION = 1

_MAX_GOAL_CHARS = 500  # session objective is agent-controlled free text; bound it.

# Connector-observed facts are booleans/counts the observer layer guarantees carry no
# secret material — safe to surface. (Never the matched secret value itself.)
_SAFE_OBSERVED_KEYS: frozenset[str] = frozenset({
    "secret_detected", "sensitive_path_touched", "scan_truncated",
    "force_push", "history_rewrite", "permission_signal", "permission_escalation",
    "large_change", "large_deletion", "added_lines", "removed_lines", "deleted_files",
    "files_changed", "new_branch", "non_fast_forward", "protected_branch",
    "binary_present", "force_intent",
})
# Repository identifiers are safe to display; file/diff content is never allowlisted.
_SAFE_REPO_KEYS: frozenset[str] = frozenset({
    "owner", "repository", "repo", "branch", "base", "base_branch", "head",
    "head_branch", "ref", "destination_ref", "source_ref", "remote", "pull_number",
    "pr_number", "commit", "workflow", "protected", "tag",
})


def _safe_subset(source: Any, keys: frozenset[str]) -> dict[str, Any]:
    """Return the allowlisted keys of a mapping whose values are JSON scalars only."""
    if not isinstance(source, dict):
        return {}
    out: dict[str, Any] = {}
    for key, value in source.items():
        if key in keys and isinstance(value, (bool, int, float, str)) and not isinstance(
            value, bytes
        ):
            out[key] = value
    return out


def _audit_metadata(
    conn: sqlite3.Connection,
    *,
    event_type: str,
    action_id: str | None = None,
    decision_id: str | None = None,
) -> dict[str, Any]:
    """Parsed metadata_json of the earliest matching audit event, or {}."""
    if decision_id is not None:
        row = conn.execute(
            "SELECT metadata_json FROM audit_log WHERE event_type = ? AND decision_id = ? "
            "ORDER BY rowid ASC LIMIT 1",
            (event_type, decision_id),
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT metadata_json FROM audit_log WHERE event_type = ? AND action_id = ? "
            "ORDER BY rowid ASC LIMIT 1",
            (event_type, action_id),
        ).fetchone()
    if row is None or row["metadata_json"] is None:
        return {}
    try:
        parsed = json.loads(row["metadata_json"])
    except (TypeError, json.JSONDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _history(conn: sqlite3.Connection, escalation_id: str) -> list[dict[str, Any]]:
    """Immutable approval history (oldest -> newest) from the audit log."""
    rows = conn.execute(
        "SELECT event_type, actor_type, actor_id, human_review_json, created_at "
        "FROM audit_log WHERE escalation_id = ? ORDER BY rowid ASC",
        (escalation_id,),
    ).fetchall()
    events: list[dict[str, Any]] = []
    for row in rows:
        note: str | None = None
        if row["human_review_json"]:
            try:
                review = json.loads(row["human_review_json"])
                if isinstance(review, dict):
                    feedback = review.get("feedback")
                    note = feedback if isinstance(feedback, str) else None
            except (TypeError, json.JSONDecodeError):
                note = None
        events.append({
            "event": row["event_type"],
            "actor": row["actor_id"],
            "actor_type": row["actor_type"],
            # audit_log.created_at is a DEFAULT CURRENT_TIMESTAMP column, so the
            # stored value is space-separated and offset-less; the timeline this
            # feeds must speak the one canonical form like every other response.
            "timestamp": format_utc(row["created_at"], name="created_at"),
            "note": note,
        })
    return events


def _linked_execution_id(conn: sqlite3.Connection, decision_id: str) -> str | None:
    """Most recent execution linked to this decision, if any (best-effort)."""
    try:
        row = conn.execute(
            "SELECT execution_id FROM executions WHERE decision_id = ? "
            "ORDER BY created_at DESC, rowid DESC LIMIT 1",
            (decision_id,),
        ).fetchone()
    except sqlite3.Error:
        return None
    return row["execution_id"] if row is not None else None


def _humanize(action_type: str) -> str:
    return action_type.replace("_", " ").strip().capitalize() if action_type else "Action"


def compose_approval_detail(  # pylint: disable=too-many-locals
    conn: sqlite3.Connection, approval_id: str, *, now: datetime | None = None
) -> dict[str, Any] | None:
    """Compose the full approval-detail payload, or None if the approval is unknown."""
    now = now or datetime.now(timezone.utc)
    approval = load_approval(conn, approval_id)
    if approval is None:
        return None

    decision = load_decision(conn, approval.decision_id)
    action_meta = _audit_metadata(conn, event_type="action_recorded", action_id=approval.action_id)
    engine_action = action_meta.get("action") if isinstance(action_meta.get("action"), dict) else {}
    decision_meta = _audit_metadata(
        conn, event_type="decision_recorded", decision_id=approval.decision_id
    )

    context = engine_action.get("context") if isinstance(engine_action.get("context"), dict) else {}
    payload = engine_action.get("payload") if isinstance(engine_action.get("payload"), dict) else {}
    observed = _safe_subset(payload.get("observed"), _SAFE_OBSERVED_KEYS)
    reversibility = (
        engine_action.get("reversibility")
        if isinstance(engine_action.get("reversibility"), dict) else {}
    )
    permissions = (
        engine_action.get("permissions")
        if isinstance(engine_action.get("permissions"), dict) else {}
    )
    target_system = engine_action.get("target_system")
    target_resource = engine_action.get("target_resource")
    goal = context.get("goal")
    if isinstance(goal, str) and len(goal) > _MAX_GOAL_CHARS:
        goal = goal[:_MAX_GOAL_CHARS]

    evidence = dict(decision.evidence) if decision is not None else {}
    risk_scores = evidence.get("risk_scores")
    risk_scores = risk_scores if isinstance(risk_scores, dict) else {}
    blast_radius = (
        evidence.get("blast_radius") if isinstance(evidence.get("blast_radius"), dict) else {}
    )
    reasons = decision_meta.get("reasons")
    reasons = list(reasons) if isinstance(reasons, list) else []
    facts_source = decision_meta.get("facts_source")
    outcome = decision.outcome.value if decision is not None else "unknown"
    risk_level = decision.risk_level if decision is not None else "unknown"
    matched_rules = list(decision.reason_codes) if decision is not None else []
    rationale = decision.explanation if decision is not None else None
    execution_id = _linked_execution_id(conn, approval.decision_id)

    expiration = expiration_fields(
        status=approval.status.value,
        created_at=approval.requested_at,
        expires_at=approval.expires_at,
        now=now,
    )

    summary_ctx = ApprovalSummaryContext(
        title=_humanize(str(engine_action.get("action_type") or "")),
        requested_by=str(engine_action.get("agent_id") or approval.action_id),
        repository=str(target_resource) if target_resource else None,
        risk=str(risk_level).capitalize(),
        reason=(reasons[0] if reasons else (rationale or "Approval required.")),
        decision=str(outcome).upper(),
    )

    repository_context = {"system": target_system, "resource": target_resource}
    repository_context.update(_safe_subset(payload.get("requested"), _SAFE_REPO_KEYS))
    repository_context.update(_safe_subset(payload.get("observed"), _SAFE_REPO_KEYS))

    detail: dict[str, Any] = {
        "approval_schema_version": APPROVAL_DETAIL_SCHEMA_VERSION,
        # Canonical approval envelope (drives the SDK Approval model).
        **approval.to_dict(),
        # ...with `status` PROJECTED over the stored value. The read paths no
        # longer expire a due approval by writing to it, so the column can lag
        # reality between the deadline passing and the next authorized mutation.
        # Emitting the stored value would make this endpoint disagree with
        # `GET /approvals`, which filters and renders the same projection -- one
        # surface calling an approval pending while the other calls it expired.
        # `expiration.expired` has always been computed this way; this makes the
        # envelope agree with the block beside it.
        "status": effective_status(
            approval.status.value, approval.expires_at, now=now,
        ),
        "human_summary": ApprovalSummaryFormatter.render(summary_ctx),
        "technical_details": {
            "request_id": action_meta.get("request_id"),
            "action_id": approval.action_id,
            "decision_id": approval.decision_id,
            "approval_id": approval.approval_id,
            "execution_id": execution_id,
            "policy_version": decision.policy_version if decision is not None else None,
            "facts_source": facts_source,
            "connector": target_system,
            "action_type": engine_action.get("action_type"),
            "target": target_resource,
            "created_at": format_utc(approval.requested_at),
            "expires_at": format_utc(approval.expires_at),
        },
        "requesting_agent": {
            "agent_name": engine_action.get("agent_id"),
            "agent_type": "agent",
            "session_id": decision.session_id if decision is not None else None,
            "run_id": decision.run_id if decision is not None else None,
            "roles": permissions.get("roles") if isinstance(permissions.get("roles"), list) else [],
        },
        "session_objective": goal,
        "decision_context": {
            "outcome": outcome,
            "matched_rules": matched_rules,
            "warnings": reasons,
            "rationale": rationale,
            "facts_source": facts_source,
            "policy_version": decision.policy_version if decision is not None else None,
            "observed": observed,
        },
        "risk_dimensions": {
            "risk_level": risk_level,
            "overall_risk": decision.risk_score if decision is not None else None,
            "scores": risk_scores,
            "environment": context.get("environment"),
            "observed": observed,
        },
        "blast_radius": blast_radius,
        "reversibility": {
            "reversible": reversibility.get("is_reversible"),
            "difficulty": reversibility.get("difficulty"),
            "time_estimate": reversibility.get("time_estimate"),
        },
        "repository_context": repository_context,
        "expiration": expiration,
        "history": _history(conn, approval.approval_id),
    }
    return detail
