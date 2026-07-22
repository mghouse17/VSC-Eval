-- Migration 006: Phase 1 canonical domain model — Project, Session, Run.
--
-- Purely additive: creates three new tables and adds nullable linkage columns
-- to the existing actions/decisions tables. No existing column, constraint,
-- trigger, or row is modified. Existing INSERT statements in voscus.db.store
-- (record_action, record_decision) use explicit column lists and are
-- unaffected by the new nullable columns.
--
-- schema_version on actions/decisions defaults to '0.2.0' for rows written
-- before this migration (matching voscus.engine.action_schema.SCHEMA_VERSION,
-- the version those rows were actually validated against) and 'unknown' is
-- deliberately NOT used here, unlike migration 004's policy_version sentinel:
-- unlike policy_version (which truly was untracked pre-migration), the engine
-- schema version for every historical row IS known — it has always been
-- "0.2.0", the only version voscus.engine.action_schema has ever declared.
--
-- Idempotent: CREATE TABLE/INDEX use IF NOT EXISTS. ALTER TABLE ADD COLUMN has
-- no IF NOT EXISTS in SQLite; re-execution is prevented by the Python runner
-- (initialize_db) checking schema_migrations before applying this file, same
-- as migration 004.

CREATE TABLE IF NOT EXISTS projects (
    project_id              TEXT NOT NULL PRIMARY KEY,
    schema_version           TEXT NOT NULL DEFAULT '1.0',
    name                     TEXT NOT NULL,
    description              TEXT,
    status                   TEXT NOT NULL DEFAULT 'active',
    default_policy_id        TEXT,
    default_policy_version   TEXT,
    settings_json            TEXT NOT NULL DEFAULT '{}',
    metadata_json            TEXT NOT NULL DEFAULT '{}',
    created_at               TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at               TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by                TEXT,
    CHECK (status IN ('active', 'archived'))
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id           TEXT NOT NULL PRIMARY KEY,
    schema_version        TEXT NOT NULL DEFAULT '1.0',
    project_id            TEXT NOT NULL,
    external_session_id   TEXT,
    -- Full ActorRef (actor_type/actor_id/agent_name/agent_version/principal),
    -- stored as one JSON blob for full fidelity — the same convention already
    -- used throughout this schema for structured sub-objects (payload_json,
    -- risk_scores_json, blast_radius_json, ...), rather than one column per
    -- ActorRef field.
    actor_json            TEXT NOT NULL,
    source                TEXT NOT NULL,
    status                TEXT NOT NULL DEFAULT 'active',
    started_at            TEXT NOT NULL,
    ended_at              TEXT,
    metadata_json         TEXT NOT NULL DEFAULT '{}',
    created_at            TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects (project_id),
    CHECK (status IN ('active', 'ended', 'expired'))
);

CREATE TABLE IF NOT EXISTS runs (
    run_id            TEXT NOT NULL PRIMARY KEY,
    schema_version     TEXT NOT NULL DEFAULT '1.0',
    project_id         TEXT NOT NULL,
    session_id         TEXT NOT NULL,
    external_run_id    TEXT,
    run_type           TEXT NOT NULL,
    status             TEXT NOT NULL DEFAULT 'pending',
    initiated_by       TEXT NOT NULL,
    started_at         TEXT,
    completed_at       TEXT,
    failure_code       TEXT,
    failure_summary    TEXT,
    parent_run_id      TEXT,
    retry_of_run_id    TEXT,
    sequence_number    INTEGER,
    metadata_json      TEXT NOT NULL DEFAULT '{}',
    created_at         TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at         TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects (project_id),
    FOREIGN KEY (session_id) REFERENCES sessions (session_id),
    FOREIGN KEY (parent_run_id) REFERENCES runs (run_id),
    FOREIGN KEY (retry_of_run_id) REFERENCES runs (run_id),
    CHECK (status IN ('pending', 'running', 'succeeded', 'failed', 'cancelled', 'timed_out'))
);

-- Linkage + schema_version columns on the existing actions/decisions tables
-- (denormalized onto each row, matching the precedent set by decisions vs.
-- audit_log: see docs/database.md "intentional overlap"). NULL on every row
-- written before this migration and on every Action that is not attached to
-- a Project/Session/Run (Phase 0 connector/CLI/API usage remains entirely
-- valid without ever populating these columns).
ALTER TABLE actions ADD COLUMN project_id TEXT;
ALTER TABLE actions ADD COLUMN session_id TEXT;
ALTER TABLE actions ADD COLUMN run_id TEXT;
ALTER TABLE actions ADD COLUMN schema_version TEXT NOT NULL DEFAULT '0.2.0';

ALTER TABLE decisions ADD COLUMN project_id TEXT;
ALTER TABLE decisions ADD COLUMN session_id TEXT;
ALTER TABLE decisions ADD COLUMN run_id TEXT;
ALTER TABLE decisions ADD COLUMN schema_version TEXT NOT NULL DEFAULT '1.0';

CREATE INDEX IF NOT EXISTS idx_projects_status ON projects (status);
CREATE INDEX IF NOT EXISTS idx_sessions_project_id ON sessions (project_id);
CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions (status);
CREATE INDEX IF NOT EXISTS idx_runs_project_id ON runs (project_id);
CREATE INDEX IF NOT EXISTS idx_runs_session_id ON runs (session_id);
CREATE INDEX IF NOT EXISTS idx_runs_status ON runs (status);
CREATE INDEX IF NOT EXISTS idx_runs_parent_run_id ON runs (parent_run_id);
CREATE INDEX IF NOT EXISTS idx_actions_project_id ON actions (project_id);
CREATE INDEX IF NOT EXISTS idx_actions_session_id ON actions (session_id);
CREATE INDEX IF NOT EXISTS idx_actions_run_id ON actions (run_id);
CREATE INDEX IF NOT EXISTS idx_decisions_project_id ON decisions (project_id);
CREATE INDEX IF NOT EXISTS idx_decisions_run_id ON decisions (run_id);

INSERT OR IGNORE INTO schema_migrations (version) VALUES ('006_domain_model_core');
