-- Migration 008: Phase 1 canonical Execution.
--
-- New table — Phase 0 has no execution concept at all (it evaluates and
-- records decisions/escalations but never attempts or records the outcome
-- of actually performing an action). Purely additive: creates one new table,
-- touches nothing else. See docs/domain-model.md "Execution".
--
-- approval_id references escalations(escalation_id) — the same table
-- Approval maps onto (see migration 007) — not a separate approvals table.
-- idempotency_key has a partial UNIQUE index (NULLs are not indexed, so any
-- number of executions may omit it) to support duplicate-execution
-- prevention without forcing every execution to declare one.

CREATE TABLE IF NOT EXISTS executions (
    execution_id       TEXT NOT NULL PRIMARY KEY,
    schema_version      TEXT NOT NULL DEFAULT '1.0',
    action_id           TEXT NOT NULL,
    decision_id         TEXT NOT NULL,
    approval_id         TEXT,
    project_id          TEXT,
    session_id          TEXT,
    run_id              TEXT,
    status              TEXT NOT NULL DEFAULT 'pending',
    executor            TEXT NOT NULL,
    started_at          TEXT,
    completed_at        TEXT,
    result_summary      TEXT,
    result_reference    TEXT,
    failure_code        TEXT,
    failure_summary     TEXT,
    observed_effects_json TEXT,
    idempotency_key     TEXT,
    metadata_json       TEXT NOT NULL DEFAULT '{}',
    created_at          TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (action_id) REFERENCES actions (action_id),
    FOREIGN KEY (decision_id) REFERENCES decisions (decision_id),
    FOREIGN KEY (approval_id) REFERENCES escalations (escalation_id),
    FOREIGN KEY (project_id) REFERENCES projects (project_id),
    FOREIGN KEY (session_id) REFERENCES sessions (session_id),
    FOREIGN KEY (run_id) REFERENCES runs (run_id),
    CHECK (status IN ('pending', 'started', 'succeeded', 'failed', 'cancelled', 'timed_out', 'unknown'))
);

CREATE INDEX IF NOT EXISTS idx_executions_action_id ON executions (action_id);
CREATE INDEX IF NOT EXISTS idx_executions_decision_id ON executions (decision_id);
CREATE INDEX IF NOT EXISTS idx_executions_approval_id ON executions (approval_id);
CREATE INDEX IF NOT EXISTS idx_executions_status ON executions (status);
CREATE INDEX IF NOT EXISTS idx_executions_run_id ON executions (run_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_executions_idempotency_key
    ON executions (idempotency_key) WHERE idempotency_key IS NOT NULL;

INSERT OR IGNORE INTO schema_migrations (version) VALUES ('008_executions');
