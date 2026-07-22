-- Migration 009: extend audit_log.event_type with the execution state-machine
-- event types.
--
-- Forward-only. Unlike the executions table (revised in place in migration 008
-- because it was an unreleased draft with no data), audit_log is a real Phase 0
-- table holding hash-chained rows, so its CHECK vocabulary is widened via the
-- same table-recreate pattern established by migration 005 — SQLite cannot ALTER
-- a CHECK constraint.
--
-- This ONLY widens the event_type CHECK. Every column (including previous_hash /
-- entry_hash) and every existing row is preserved byte-for-byte; the hash chain
-- is untouched. Execution audit events carry their execution_id and
-- previous/new status inside metadata_json (already one of the 14 hashed
-- canonical fields), so NO new hashed column is introduced and the audit hash
-- protocol version does not change.
--
-- Idempotency: protected at the Python runner level via schema_migrations.

PRAGMA foreign_keys = OFF;

CREATE TABLE IF NOT EXISTS audit_log_v3 (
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
        'execution_reconciliation_attempted'
    ))
);

INSERT OR IGNORE INTO audit_log_v3
    SELECT
        audit_id, action_id, decision_id, escalation_id,
        event_type, actor_type, actor_id, decision,
        triggered_rules_json, risk_scores_json,
        blast_radius_json, human_review_json, metadata_json,
        previous_hash, entry_hash, created_at
    FROM audit_log;

DROP TABLE audit_log;
ALTER TABLE audit_log_v3 RENAME TO audit_log;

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

INSERT OR IGNORE INTO schema_migrations (version) VALUES ('009_audit_execution_events');
