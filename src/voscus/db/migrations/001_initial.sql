-- Migration 001: initial schema
-- Idempotent: safe to run multiple times via IF NOT EXISTS.
-- Migration naming convention: 001_, 002_, 003_ prefix for lexicographic ordering.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version    TEXT NOT NULL PRIMARY KEY,
    applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS actions (
    action_id       TEXT NOT NULL PRIMARY KEY,
    timestamp       TEXT NOT NULL,
    agent_id        TEXT NOT NULL,
    action_type     TEXT NOT NULL,
    target_system   TEXT NOT NULL,
    target_resource TEXT NOT NULL,
    payload_json    TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS decisions (
    decision_id          TEXT NOT NULL PRIMARY KEY,
    action_id            TEXT NOT NULL,
    decision             TEXT NOT NULL,
    triggered_rules_json TEXT NOT NULL,
    risk_scores_json     TEXT NOT NULL,
    blast_radius_json    TEXT NOT NULL,
    explanation_json     TEXT,
    created_at           TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (action_id) REFERENCES actions (action_id)
);

CREATE TABLE IF NOT EXISTS escalations (
    escalation_id TEXT NOT NULL PRIMARY KEY,
    decision_id   TEXT NOT NULL,
    role          TEXT NOT NULL,
    urgency       TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'pending',
    created_at    TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    resolved_at   TEXT,
    FOREIGN KEY (decision_id) REFERENCES decisions (decision_id),
    CHECK (status IN ('pending', 'approved', 'rejected', 'cancelled')),
    CHECK (urgency IN ('low', 'medium', 'high', 'critical'))
);

CREATE TABLE IF NOT EXISTS audit_log (
    audit_id             TEXT NOT NULL PRIMARY KEY,
    action_id            TEXT NOT NULL,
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

-- actions indexes
CREATE INDEX IF NOT EXISTS idx_actions_agent_id      ON actions (agent_id);
CREATE INDEX IF NOT EXISTS idx_actions_timestamp     ON actions (timestamp);
CREATE INDEX IF NOT EXISTS idx_actions_action_type   ON actions (action_type);
CREATE INDEX IF NOT EXISTS idx_actions_target_system ON actions (target_system);
CREATE INDEX IF NOT EXISTS idx_actions_created_at    ON actions (created_at);

-- decisions indexes
CREATE INDEX IF NOT EXISTS idx_decisions_action_id  ON decisions (action_id);
CREATE INDEX IF NOT EXISTS idx_decisions_decision   ON decisions (decision);
CREATE INDEX IF NOT EXISTS idx_decisions_created_at ON decisions (created_at);

-- escalations indexes
CREATE INDEX IF NOT EXISTS idx_escalations_decision_id ON escalations (decision_id);
CREATE INDEX IF NOT EXISTS idx_escalations_status      ON escalations (status);
CREATE INDEX IF NOT EXISTS idx_escalations_urgency     ON escalations (urgency);
CREATE INDEX IF NOT EXISTS idx_escalations_created_at  ON escalations (created_at);

-- audit_log indexes
CREATE INDEX IF NOT EXISTS idx_audit_action_id    ON audit_log (action_id);
CREATE INDEX IF NOT EXISTS idx_audit_decision_id  ON audit_log (decision_id);
CREATE INDEX IF NOT EXISTS idx_audit_event_type   ON audit_log (event_type);
CREATE INDEX IF NOT EXISTS idx_audit_actor_id     ON audit_log (actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_created_at   ON audit_log (created_at);

-- Record this migration as applied.
INSERT OR IGNORE INTO schema_migrations (version) VALUES ('001_initial');
