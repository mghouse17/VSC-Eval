-- Voscus Core canonical domain schema
-- This file represents what the database should look like.
-- It contains domain tables only; schema_migrations belongs in migrations/.
-- For the runnable migration, see migrations/001_initial.sql.

CREATE TABLE actions (
    action_id       TEXT NOT NULL PRIMARY KEY,
    timestamp       TEXT NOT NULL,
    agent_id        TEXT NOT NULL,
    action_type     TEXT NOT NULL,
    target_system   TEXT NOT NULL,
    target_resource TEXT NOT NULL,
    payload_json    TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE decisions (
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

-- Many decisions may reference the same action (re-evaluation, policy updates, overrides).
CREATE TABLE escalations (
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

-- Append-only through the Voscus store API.
-- Database-level immutability (triggers) deferred to Phase 1.
CREATE TABLE audit_log (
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
CREATE INDEX idx_actions_agent_id      ON actions (agent_id);
CREATE INDEX idx_actions_timestamp     ON actions (timestamp);
CREATE INDEX idx_actions_action_type   ON actions (action_type);
CREATE INDEX idx_actions_target_system ON actions (target_system);
CREATE INDEX idx_actions_created_at    ON actions (created_at);

-- decisions indexes
CREATE INDEX idx_decisions_action_id  ON decisions (action_id);
CREATE INDEX idx_decisions_decision   ON decisions (decision);
CREATE INDEX idx_decisions_created_at ON decisions (created_at);

-- escalations indexes
CREATE INDEX idx_escalations_decision_id ON escalations (decision_id);
CREATE INDEX idx_escalations_status      ON escalations (status);
CREATE INDEX idx_escalations_urgency     ON escalations (urgency);
CREATE INDEX idx_escalations_created_at  ON escalations (created_at);

-- audit_log indexes
CREATE INDEX idx_audit_action_id    ON audit_log (action_id);
CREATE INDEX idx_audit_decision_id  ON audit_log (decision_id);
CREATE INDEX idx_audit_event_type   ON audit_log (event_type);
CREATE INDEX idx_audit_actor_id     ON audit_log (actor_id);
CREATE INDEX idx_audit_created_at   ON audit_log (created_at);

-- Append-only enforcement triggers (applied via migrations/002_audit_triggers.sql).
-- Violations raise sqlite3.IntegrityError in Python's sqlite3 module.
CREATE TRIGGER prevent_audit_log_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER prevent_audit_log_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
