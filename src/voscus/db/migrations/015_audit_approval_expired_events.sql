-- Migration 015: extend audit_log.event_type with the approval expiry event type.
--
-- Forward-only. audit_log is a real hash-chained table, so its CHECK vocabulary
-- is widened via the table-recreate pattern established by migrations 005, 009,
-- 010, 011, 012, and 013 — SQLite cannot ALTER a CHECK constraint.
--
-- This ONLY widens the event_type CHECK by adding 'approval_expired' (emitted by
-- the lazy approval-expiration sweep, store.expire_escalation_if_due). Every column
-- (including previous_hash / entry_hash) and every existing row is preserved
-- byte-for-byte; the hash chain is untouched. The expiry event carries its detail
-- inside metadata_json (already one of the hashed canonical fields), so NO new
-- hashed column is introduced and the audit hash protocol version does not change.
--
-- Idempotency: protected at the Python runner level via schema_migrations.

PRAGMA foreign_keys = OFF;

CREATE TABLE IF NOT EXISTS audit_log_v8 (
    audit_id             TEXT NOT NULL PRIMARY KEY,
    action_id            TEXT,
    decision_id          TEXT,
    escalation_id        TEXT,
    event_type           TEXT NOT NULL,
    actor_type           TEXT NOT NULL,
    actor_id             TEXT NOT NULL,
    decision             TEXT,
    triggered_rules_json TEXT,
    risk_scores_json     TEXT,
    blast_radius_json    TEXT,
    human_review_json    TEXT,
    metadata_json        TEXT,
    previous_hash        TEXT,
    entry_hash           TEXT,
    created_at           TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (action_id)     REFERENCES actions (action_id),
    FOREIGN KEY (decision_id)   REFERENCES decisions (decision_id),
    FOREIGN KEY (escalation_id) REFERENCES escalations (escalation_id),
    CHECK (actor_type IN ('agent', 'human', 'system', 'admin')),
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
        'approval_expired'
    ))
);

INSERT OR IGNORE INTO audit_log_v8
    SELECT
        audit_id, action_id, decision_id, escalation_id,
        event_type, actor_type, actor_id, decision,
        triggered_rules_json, risk_scores_json,
        blast_radius_json, human_review_json, metadata_json,
        previous_hash, entry_hash, created_at
    FROM audit_log;

DROP TABLE audit_log;
ALTER TABLE audit_log_v8 RENAME TO audit_log;

CREATE INDEX IF NOT EXISTS idx_audit_action_id   ON audit_log (action_id);
CREATE INDEX IF NOT EXISTS idx_audit_decision_id ON audit_log (decision_id);
CREATE INDEX IF NOT EXISTS idx_audit_event_type  ON audit_log (event_type);
CREATE INDEX IF NOT EXISTS idx_audit_actor_id    ON audit_log (actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_created_at  ON audit_log (created_at);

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

PRAGMA foreign_keys = ON;

INSERT OR IGNORE INTO schema_migrations (version) VALUES ('015_audit_approval_expired_events');
