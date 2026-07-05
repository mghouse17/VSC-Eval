-- Migration 005: Add hash-chain columns to audit_log and make action_id nullable.
--
-- This migration completely recreates audit_log because SQLite does not support
-- ALTER COLUMN to remove NOT NULL. Side effects:
--   - action_id becomes nullable (required for system events like policy_reloaded)
--   - two new columns: previous_hash TEXT, entry_hash TEXT (nullable; NULL for
--     legacy rows copied from pre-migration data)
--   - all 5 audit_log indexes are recreated
--   - both append-only triggers (from migration 002) are recreated (dropping the
--     old table also drops its triggers)
--
-- Any future trigger or index additions must also update this migration or later ones.
-- Idempotency: protected at the Python runner level via schema_migrations check.

PRAGMA foreign_keys = OFF;

CREATE TABLE IF NOT EXISTS audit_log_v2 (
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
        'human_review_recorded'
    ))
);

INSERT OR IGNORE INTO audit_log_v2
    SELECT
        audit_id, action_id, decision_id, escalation_id,
        event_type, actor_type, actor_id, decision,
        triggered_rules_json, risk_scores_json,
        blast_radius_json, human_review_json, metadata_json,
        NULL, NULL, created_at
    FROM audit_log;

DROP TABLE audit_log;
ALTER TABLE audit_log_v2 RENAME TO audit_log;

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

INSERT OR IGNORE INTO schema_migrations (version) VALUES ('005_audit_hash_chain');
