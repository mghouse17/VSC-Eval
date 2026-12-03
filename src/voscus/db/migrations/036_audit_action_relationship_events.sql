-- voscus:atomic:rebuild
--
-- Migration 036: audit Action-relationship creation.
--
-- Forward-only. audit_log is hash-chained, so its CHECK vocabulary is widened
-- via the table-recreate pattern established by migrations 005, 009-013, 015,
-- 016, 019, 023, 028, 032 and 034 -- SQLite cannot ALTER a CHECK constraint.
--
-- ONE change: the event_type CHECK gains 'action_relationship_recorded'. No
-- hash field changes, no new columns.
--
-- WHY a success event here, when hierarchy linkage deliberately has none:
-- linkage is always committed in the same transaction as action_recorded, so
-- that event already fixes its position in history. A PARENT_OF edge can be
-- asserted LONG AFTER both Actions exist, so it is an independent durable
-- event with no position of its own. Timeline/replay reconstruct ordering from
-- audit_log, so a causal assertion absent from it could never be placed.
--
-- The row in action_relationships stays the authoritative relationship state;
-- audit_log is ordering evidence. This does not make audit_log a second
-- relationship store.
--
-- ONE extensible event type, not one per relationship type: the specific type
-- rides in metadata_json alongside both action ids, matching how
-- execution_transition_rejected carries reason_code.
--
-- action_id is PERMITTED and carries the CHILD (to_action_id) -- the Action
-- gaining a parent -- so the audit row joins to it.
--
-- NO HASH FORMAT CHANGE, copied verbatim. ROW ORDER IS LOAD-BEARING.
-- FAIL CLOSED -- no IF NOT EXISTS / OR IGNORE on any clause below.

CREATE TABLE audit_log_v36 (
    audit_id              TEXT NOT NULL PRIMARY KEY,
    action_id             TEXT,
    decision_id           TEXT,
    escalation_id         TEXT,
    execution_id          TEXT,
    event_type            TEXT NOT NULL,
    actor_type            TEXT NOT NULL,
    actor_id              TEXT NOT NULL,
    decision              TEXT,
    triggered_rules_json  TEXT,
    risk_scores_json      TEXT,
    blast_radius_json     TEXT,
    human_review_json     TEXT,
    metadata_json         TEXT,
    previous_hash         TEXT,
    entry_hash            TEXT,
    hash_protocol_version INTEGER,
    created_at            TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (action_id)     REFERENCES actions (action_id),
    FOREIGN KEY (decision_id)   REFERENCES decisions (decision_id),
    FOREIGN KEY (escalation_id) REFERENCES escalations (escalation_id),
    FOREIGN KEY (execution_id)  REFERENCES executions (execution_id),
    CHECK (actor_type IN ('agent', 'human', 'system', 'admin')),
    CHECK (hash_protocol_version IS NULL OR hash_protocol_version IN (1, 2)),
    CHECK (event_type IN (
        'action_recorded',
        'decision_recorded',
        'escalation_created',
        'escalation_resolved',
        'policy_reloaded',
        'human_review_recorded',
        'execution_recorded',
        'execution_transitioned',
        'execution_transition_rejected',
        'execution_reconciliation_attempted',
        'guarded_fs_preflight_rejected',
        'guarded_fs_evaluated',
        'guarded_fs_blocked',
        'guarded_fs_authorization_required',
        'guarded_fs_execution_started',
        'guarded_fs_executed',
        'guarded_fs_failed',
        'guarded_shell_preflight_rejected',
        'guarded_shell_evaluated',
        'guarded_shell_blocked',
        'guarded_shell_authorization_required',
        'guarded_shell_execution_started',
        'guarded_shell_executed',
        'guarded_shell_failed',
        'guarded_git_preflight_rejected',
        'guarded_git_evaluated',
        'guarded_git_blocked',
        'guarded_git_authorization_required',
        'guarded_git_execution_started',
        'guarded_git_executed',
        'guarded_git_failed',
        'github_gateway_preflight_rejected',
        'github_gateway_evaluated',
        'github_gateway_blocked',
        'github_gateway_authorization_required',
        'github_gateway_execution_started',
        'github_gateway_forwarded',
        'github_gateway_succeeded',
        'github_gateway_failed',
        'approval_expired',
        'approval_authorization_consumed',
        'approval_authorization_superseded',
        'operation_ledger_claimed',
        'operation_ledger_responded',
        'operation_ledger_replayed',
        'operation_ledger_resumed',
        'operation_ledger_released',
        'operation_ledger_fenced',
        'operation_ledger_abandoned',
        'operation_ledger_restarted',
        'execution_reconciliation_resolved',
        'payload_rejected_unsafe',
        'legacy_ledger_migrated',
        'approval_capability_reissued',
        'recovery_operations_listed',
        'recovery_operation_inspected',
        -- Migration 028: Session/Run lifecycle events.
        'session_started',
        'session_completed',
        'run_started',
        'run_completed',
        -- Migration 032: explicit Project provisioning.
        'project_created',
        'project_grant_added',
        -- Migration 034: refused hierarchy linkage.
        'hierarchy_link_rejected',
        -- Migration 036: Action-relationship creation.
        'action_relationship_recorded'
    ))
);

INSERT INTO audit_log_v36 (
    audit_id, action_id, decision_id, escalation_id, execution_id,
    event_type, actor_type, actor_id, decision,
    triggered_rules_json, risk_scores_json,
    blast_radius_json, human_review_json, metadata_json,
    previous_hash, entry_hash, hash_protocol_version, created_at
)
SELECT
    audit_id, action_id, decision_id, escalation_id, execution_id,
    event_type, actor_type, actor_id, decision,
    triggered_rules_json, risk_scores_json,
    blast_radius_json, human_review_json, metadata_json,
    previous_hash, entry_hash, hash_protocol_version, created_at
FROM audit_log
ORDER BY rowid ASC;

DROP TABLE IF EXISTS temp._m036_rowcount_assert;

CREATE TEMP TABLE _m036_rowcount_assert (
    copied_all INTEGER NOT NULL CHECK (copied_all = 1)
);

INSERT INTO temp._m036_rowcount_assert (copied_all)
SELECT CASE
    WHEN (SELECT COUNT(*) FROM audit_log_v36) = (SELECT COUNT(*) FROM audit_log)
    THEN 1 ELSE 0
END;

DROP TABLE temp._m036_rowcount_assert;

DROP TABLE audit_log;

ALTER TABLE audit_log_v36 RENAME TO audit_log;

CREATE INDEX IF NOT EXISTS idx_audit_action_id    ON audit_log (action_id);
CREATE INDEX IF NOT EXISTS idx_audit_decision_id  ON audit_log (decision_id);
CREATE INDEX IF NOT EXISTS idx_audit_execution_id ON audit_log (execution_id);
CREATE INDEX IF NOT EXISTS idx_audit_event_type   ON audit_log (event_type);
CREATE INDEX IF NOT EXISTS idx_audit_actor_id     ON audit_log (actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_created_at   ON audit_log (created_at);

CREATE TRIGGER IF NOT EXISTS prevent_audit_log_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS prevent_audit_log_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
