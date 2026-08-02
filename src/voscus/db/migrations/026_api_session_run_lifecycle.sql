-- voscus:atomic
-- Migration 026: authenticated API ownership and outer idempotency for the
-- existing canonical Session/Run domain tables. Existing non-API rows remain
-- ownerless and are never disclosed through the agent HTTP surface.

CREATE TABLE api_project_scopes (
    agent_id       TEXT NOT NULL,
    project_scope  TEXT NOT NULL,
    project_id     TEXT NOT NULL UNIQUE,
    created_at     TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (agent_id, project_scope),
    FOREIGN KEY (project_id) REFERENCES projects (project_id)
);

ALTER TABLE sessions ADD COLUMN owner_agent_id TEXT;
ALTER TABLE sessions ADD COLUMN project_scope TEXT;
ALTER TABLE sessions ADD COLUMN create_idempotency_key TEXT;
ALTER TABLE sessions ADD COLUMN create_fingerprint TEXT;
ALTER TABLE sessions ADD COLUMN completion_idempotency_key TEXT;
ALTER TABLE sessions ADD COLUMN completion_fingerprint TEXT;

CREATE UNIQUE INDEX uq_api_sessions_create_key
    ON sessions (owner_agent_id, project_scope, create_idempotency_key)
    WHERE owner_agent_id IS NOT NULL;
CREATE UNIQUE INDEX uq_api_sessions_completion_key
    ON sessions (owner_agent_id, project_scope, completion_idempotency_key)
    WHERE completion_idempotency_key IS NOT NULL;
CREATE INDEX idx_api_sessions_owner
    ON sessions (owner_agent_id, project_scope, session_id);

ALTER TABLE runs ADD COLUMN owner_agent_id TEXT;
ALTER TABLE runs ADD COLUMN project_scope TEXT;
ALTER TABLE runs ADD COLUMN objective TEXT;
ALTER TABLE runs ADD COLUMN summary TEXT;
ALTER TABLE runs ADD COLUMN create_idempotency_key TEXT;
ALTER TABLE runs ADD COLUMN create_fingerprint TEXT;
ALTER TABLE runs ADD COLUMN completion_idempotency_key TEXT;
ALTER TABLE runs ADD COLUMN completion_fingerprint TEXT;

CREATE UNIQUE INDEX uq_api_runs_create_key
    ON runs (owner_agent_id, project_scope, create_idempotency_key)
    WHERE owner_agent_id IS NOT NULL;
CREATE UNIQUE INDEX uq_api_runs_completion_key
    ON runs (owner_agent_id, project_scope, completion_idempotency_key)
    WHERE completion_idempotency_key IS NOT NULL;
CREATE INDEX idx_api_runs_owner
    ON runs (owner_agent_id, project_scope, run_id);
