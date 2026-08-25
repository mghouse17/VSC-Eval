"""Per-event-type linkage rules for the audit log.

The audit found that guarded, gateway and reconciliation events wrote
``action_id=None`` even after a canonical action existed, which prevented
relational reconstruction of an operation. A blanket rule ("only structural
preflight events may omit action_id") is wrong in the other direction: several
event types legitimately have no action at all — ``policy_reloaded`` fires at
startup, ``payload_rejected_unsafe`` fires *before* an action is built precisely
so an unsafe payload is never persisted, and ``legacy_ledger_migrated`` describes
a schema migration.

So the rule is per event type. Each entry declares:

``required``
    Identifiers that MUST be present. Absence is a programming error and is
    rejected at write time.

``permitted``
    Identifiers that MAY be present. Anything neither required nor permitted is
    rejected — an event must not carry an identifier it has no business
    carrying, which is what keeps the matrix meaningful rather than decorative.

Exhaustiveness is enforced by test: adding an event type to the ``audit_log``
CHECK constraint without adding it here fails
``test_every_event_type_has_a_linkage_matrix_entry``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

__all__ = [
    "LinkageRule",
    "AUDIT_LINKAGE",
    "LINKAGE_FIELDS",
    "ACTION_LINKAGE_PENDING",
    "linkage_violation",
]

LINKAGE_FIELDS: Final[tuple[str, ...]] = (
    "action_id",
    "decision_id",
    "escalation_id",
    "execution_id",
)

_ALL = frozenset(LINKAGE_FIELDS)
_NONE: frozenset[str] = frozenset()


@dataclass(frozen=True)
class LinkageRule:
    """Which identifiers an event type must and may carry."""

    required: frozenset[str] = _NONE
    permitted: frozenset[str] = _ALL

    def __post_init__(self) -> None:
        unknown = (self.required | self.permitted) - _ALL
        if unknown:
            raise ValueError(f"unknown linkage field(s): {sorted(unknown)}")
        if not self.required <= self.permitted:
            raise ValueError("every required field must also be permitted")


def _rule(required: tuple[str, ...] = (), permitted: tuple[str, ...] = ()) -> LinkageRule:
    req = frozenset(required)
    return LinkageRule(required=req, permitted=req | frozenset(permitted))


# ---------------------------------------------------------------------------
# Empty, and it must stay that way.
#
# This once listed the guarded-facade and gateway events that SHOULD require
# action_id but could not, because those services audited with action_id=None
# even after a canonical action existed. Every one of them now threads the real
# ids, so the debt is paid and the rules below REQUIRE the linkage instead of
# merely permitting it.
#
# Re-adding an entry here would silently re-open the audit's "weak audit
# linkage" finding, so test_action_linkage_debt_stays_paid fails if this set is
# ever non-empty again.
# ---------------------------------------------------------------------------
ACTION_LINKAGE_PENDING: Final[frozenset[str]] = frozenset()

# A connector stage event is emitted only after the action and decision are
# persisted, so both ids are always available and are now mandatory.
_GOVERNED_STAGE = _rule(
    required=("action_id", "decision_id"),
    permitted=("escalation_id", "execution_id"),
)

AUDIT_LINKAGE: Final[dict[str, LinkageRule]] = {
    # --- canonical governance chain -------------------------------------
    "action_recorded": _rule(required=("action_id",)),
    "decision_recorded": _rule(required=("action_id", "decision_id")),
    "escalation_created": _rule(required=("action_id", "decision_id", "escalation_id")),
    "escalation_resolved": _rule(required=("action_id", "decision_id", "escalation_id")),
    "human_review_recorded": _rule(required=("action_id",),
                                   permitted=("decision_id", "escalation_id")),
    "approval_expired": _rule(required=("escalation_id",),
                              permitted=("action_id", "decision_id")),
    "approval_authorization_consumed": _rule(
        required=("escalation_id",),
        permitted=("action_id", "decision_id", "execution_id"),
    ),
    "approval_authorization_superseded": _rule(
        required=("escalation_id",), permitted=("action_id", "decision_id"),
    ),
    # Stricter than consumption, which permits execution_id. A re-issue exists
    # only to recover a capability for one specific already-claimed execution,
    # and the whole safety argument rests on that execution's status, so an
    # event that cannot name it is not reviewable.
    "approval_capability_reissued": _rule(
        required=("escalation_id", "action_id", "decision_id", "execution_id"),
    ),

    # --- no action exists, by design -------------------------------------
    # Fires at startup / on reload; there is no action.
    "policy_reloaded": _rule(),
    # Fires BEFORE an action is built, which is the point: an unsafe payload
    # must never be persisted into an action row.
    "payload_rejected_unsafe": _rule(),
    # Describes a schema migration, not an agent operation.
    "legacy_ledger_migrated": _rule(),
    # Recovery listing can return zero rows; inspection may target a stranded
    # pre-evaluation claim. Linkage is carried whenever the row has it, but is
    # not required because those two valid cases have no canonical action.
    "recovery_operations_listed": _rule(),
    "recovery_operation_inspected": _rule(
        permitted=("action_id", "decision_id", "escalation_id", "execution_id")
    ),

    # --- execution state machine -----------------------------------------
    "execution_recorded": _rule(required=("action_id", "decision_id", "execution_id"),
                                permitted=("escalation_id",)),
    "execution_transitioned": _rule(required=("execution_id",),
                                    permitted=("action_id", "decision_id",
                                               "escalation_id")),
    "execution_transition_rejected": _rule(required=("execution_id",),
                                           permitted=("action_id", "decision_id",
                                                      "escalation_id")),
    # Recovery events: an execution may be unknown at the point of the attempt,
    # so nothing is required — but when the attempt IS tied to a known execution
    # the full governance chain is carried, which is the point of the linkage.
    "execution_reconciliation_attempted": _rule(
        permitted=("execution_id", "action_id", "decision_id", "escalation_id"),
    ),
    "execution_reconciliation_resolved": _rule(
        required=("execution_id",),
        permitted=("action_id", "decision_id", "escalation_id"),
    ),

    # --- operation ledger lifecycle --------------------------------------
    # The ledger claims a key BEFORE anything is evaluated, so early lifecycle
    # events legitimately have no action yet.
    "operation_ledger_claimed": _rule(),
    # Used when a ledger response is finalized, both for a no-dispatch policy
    # response and for a terminal execution result. The latter must carry the
    # execution id so the operation-key digest is relationally reconstructable
    # even when the caller never performs a replay.
    "operation_ledger_responded": _rule(permitted=("action_id", "decision_id",
                                                   "escalation_id", "execution_id")),
    "operation_ledger_replayed": _rule(permitted=("action_id", "decision_id",
                                                  "escalation_id", "execution_id")),
    "operation_ledger_resumed": _rule(permitted=("action_id", "decision_id",
                                                 "escalation_id", "execution_id")),
    "operation_ledger_released": _rule(permitted=("action_id", "decision_id",
                                                  "escalation_id", "execution_id")),
    "operation_ledger_fenced": _rule(permitted=("action_id", "decision_id",
                                                "escalation_id", "execution_id")),
    "operation_ledger_abandoned": _rule(permitted=("action_id", "decision_id",
                                                   "escalation_id", "execution_id")),
    "operation_ledger_restarted": _rule(permitted=("action_id", "decision_id",
                                                   "escalation_id")),

    # --- guarded connectors ----------------------------------------------
    # Structural preflight rejection precedes normalization: no action can exist.
    "guarded_fs_preflight_rejected": _rule(),
    "guarded_shell_preflight_rejected": _rule(),
    "guarded_git_preflight_rejected": _rule(),
    "github_gateway_preflight_rejected": _rule(),

    "guarded_fs_evaluated": _GOVERNED_STAGE,
    "guarded_fs_blocked": _GOVERNED_STAGE,
    "guarded_fs_authorization_required": _GOVERNED_STAGE,
    "guarded_fs_execution_started": _GOVERNED_STAGE,
    "guarded_fs_executed": _GOVERNED_STAGE,
    "guarded_fs_failed": _GOVERNED_STAGE,
    "guarded_shell_evaluated": _GOVERNED_STAGE,
    "guarded_shell_blocked": _GOVERNED_STAGE,
    "guarded_shell_authorization_required": _GOVERNED_STAGE,
    "guarded_shell_execution_started": _GOVERNED_STAGE,
    "guarded_shell_executed": _GOVERNED_STAGE,
    "guarded_shell_failed": _GOVERNED_STAGE,
    "guarded_git_evaluated": _GOVERNED_STAGE,
    "guarded_git_blocked": _GOVERNED_STAGE,
    "guarded_git_authorization_required": _GOVERNED_STAGE,
    "guarded_git_execution_started": _GOVERNED_STAGE,
    "guarded_git_executed": _GOVERNED_STAGE,
    "guarded_git_failed": _GOVERNED_STAGE,
    "github_gateway_evaluated": _GOVERNED_STAGE,
    "github_gateway_blocked": _GOVERNED_STAGE,
    "github_gateway_authorization_required": _GOVERNED_STAGE,
    "github_gateway_execution_started": _GOVERNED_STAGE,
    "github_gateway_forwarded": _GOVERNED_STAGE,
    "github_gateway_succeeded": _GOVERNED_STAGE,
    "github_gateway_failed": _GOVERNED_STAGE,

    # --- session/run lifecycle --------------------------------------------
    # Sessions and Runs are not Actions: they never have an action/decision/
    # escalation/execution id of their own. session_id/run_id/project_id are
    # carried in metadata_json instead (see migration 028).
    "session_started": _rule(),
    "session_completed": _rule(),
    "run_started": _rule(),
    "run_completed": _rule(),

    # --- project provisioning ---------------------------------------------
    # Same reasoning as the session/run events above: a Project and an agent
    # grant are not Actions. project_id/project_key/agent_id are carried in
    # metadata_json (see migration 032).
    "project_created": _rule(),
    "project_grant_added": _rule(),

    # --- project lifecycle mutations ---------------------------------------
    # Same reasoning as project_created: a Project mutation is not an Action.
    "project_updated": _rule(),
    "project_archived": _rule(),

    # --- refused hierarchy linkage -----------------------------------------
    # Permitted, not required: the Action may not exist yet when an incomplete
    # hierarchy is refused, and a reparent attempt names the row it protected.
    "hierarchy_link_rejected": _rule(permitted=("action_id", "decision_id")),

    # --- action relationships -----------------------------------------------
    # action_id carries the CHILD; the parent and the relationship id ride in
    # metadata_json, the same way the session/run events carry their ids.
    "action_relationship_recorded": _rule(permitted=("action_id",)),
}


def linkage_violation(
    event_type: str,
    *,
    action_id: str | None,
    decision_id: str | None,
    escalation_id: str | None,
    execution_id: str | None,
) -> str | None:
    """Return a human-readable violation, or None when the linkage is valid.

    Unknown event types return None: the ``event_type`` allowlist in
    ``store._VALID_EVENT_TYPE`` and the database CHECK constraint are the
    authority on which types exist, and duplicating that rejection here would
    produce a misleading error message.
    """
    rule = AUDIT_LINKAGE.get(event_type)
    if rule is None:
        return None
    present = {
        name: value
        for name, value in (
            ("action_id", action_id),
            ("decision_id", decision_id),
            ("escalation_id", escalation_id),
            ("execution_id", execution_id),
        )
        if value is not None
    }
    missing = sorted(rule.required - set(present))
    if missing:
        return (
            f"audit event {event_type!r} requires {missing} "
            f"but they were not supplied"
        )
    forbidden = sorted(set(present) - rule.permitted)
    if forbidden:
        return (
            f"audit event {event_type!r} must not carry {forbidden}"
        )
    return None
