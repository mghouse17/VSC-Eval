-- Migration 008: Phase 1 canonical Execution (execution state machine).
--
-- New table — Phase 0 has no execution concept at all (it evaluates and
-- records decisions/escalations but never attempts or records the outcome
-- of actually performing an action). Purely additive: creates one new table,
-- touches nothing else. See docs/execution-state-machine.md.
--
-- This file was revised in place before Phase 1 release: the executions
-- schema was an unreleased draft (no persisted rows, no writer, no API/SDK
-- consumer), so the final execution lifecycle (PENDING/AUTHORIZED/EXECUTING/
-- SUCCEEDED/FAILED/CANCELLED/TIMED_OUT/UNKNOWN) plus the authorization,
-- retry-lineage, request-tracing, idempotency-fingerprint, and reconciliation
-- columns are established here rather than in a follow-on migration. Runtime
-- databases are not committed, so every fresh install receives this schema
-- directly; developers regenerate their local dev DB by deleting it.
--
-- approval_id references escalations(escalation_id) — the same table Approval
-- maps onto (see migration 007) — not a separate approvals table.
-- Idempotency uniqueness is scoped to (project_id, idempotency_key) via a
-- composite partial UNIQUE index (NULL keys are not indexed).

CREATE TABLE IF NOT EXISTS executions (
    execution_id                  TEXT NOT NULL PRIMARY KEY,
    schema_version                TEXT NOT NULL DEFAULT '1.0',
    action_id                     TEXT NOT NULL,
    decision_id                   TEXT NOT NULL,
    approval_id                   TEXT,
    project_id                    TEXT,
    session_id                    TEXT,
    run_id                        TEXT,
    status                        TEXT NOT NULL DEFAULT 'pending',
    executor_type                 TEXT NOT NULL,
    executor_id                   TEXT NOT NULL,
    request_id                    TEXT NOT NULL,
    request_fingerprint           TEXT NOT NULL,
    idempotency_key               TEXT,
    retry_of_execution_id         TEXT,
    attempt_number                INTEGER NOT NULL DEFAULT 1,
    started_at                    TEXT,
    authorized_at                 TEXT,
    completed_at                  TEXT,
    timed_out_at                  TEXT,
    unknown_at                    TEXT,
    cancelled_at                  TEXT,
    last_reconciliation_attempt_at TEXT,
    result_summary                TEXT,
    result_reference              TEXT,
    failure_code                  TEXT,
    failure_summary               TEXT,
    cancellation_reason           TEXT,
    observed_effects_json         TEXT,
    metadata_json                 TEXT NOT NULL DEFAULT '{}',
    created_at                    TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (action_id) REFERENCES actions (action_id),
    FOREIGN KEY (decision_id) REFERENCES decisions (decision_id),
    FOREIGN KEY (approval_id) REFERENCES escalations (escalation_id),
    FOREIGN KEY (project_id) REFERENCES projects (project_id),
    FOREIGN KEY (session_id) REFERENCES sessions (session_id),
    FOREIGN KEY (run_id) REFERENCES runs (run_id),
    FOREIGN KEY (retry_of_execution_id) REFERENCES executions (execution_id),
    CHECK (attempt_number >= 1),
    CHECK (status IN (
        'pending', 'authorized', 'executing', 'succeeded',
        'failed', 'cancelled', 'timed_out', 'unknown'
    ))
);

CREATE INDEX IF NOT EXISTS idx_executions_action_id   ON executions (action_id);
CREATE INDEX IF NOT EXISTS idx_executions_decision_id ON executions (decision_id);
CREATE INDEX IF NOT EXISTS idx_executions_approval_id ON executions (approval_id);
CREATE INDEX IF NOT EXISTS idx_executions_project_id  ON executions (project_id);
CREATE INDEX IF NOT EXISTS idx_executions_status      ON executions (status);
CREATE INDEX IF NOT EXISTS idx_executions_run_id      ON executions (run_id);
CREATE INDEX IF NOT EXISTS idx_executions_request_id  ON executions (request_id);
CREATE INDEX IF NOT EXISTS idx_executions_retry_of    ON executions (retry_of_execution_id);

-- Idempotency uniqueness scope: (project_id, idempotency_key). NULL keys are
-- not indexed, so an execution may omit the key entirely. project_id is
-- COALESCE'd to '' inside the index because SQLite treats NULL values as
-- DISTINCT in a UNIQUE index — without this, two project-less executions
-- sharing an idempotency_key would NOT collide and idempotency would silently
-- break for executions with no project. A project_id is a UUID, so it can never
-- equal '' and collide with the NULL-project bucket.
CREATE UNIQUE INDEX IF NOT EXISTS idx_executions_project_idempotency_key
    ON executions (COALESCE(project_id, ''), idempotency_key) WHERE idempotency_key IS NOT NULL;

INSERT OR IGNORE INTO schema_migrations (version) VALUES ('008_executions');
