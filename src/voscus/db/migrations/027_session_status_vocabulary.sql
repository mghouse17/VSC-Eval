-- voscus:atomic:rebuild
--
-- Migration 027: widen Session status vocabulary to match Phase 2's minimum
-- state set (pending/active/completed/failed/cancelled/expired) and add
-- failure_code/failure_summary, mirroring the columns runs already has.
--
-- Forward-only. sessions.status is a CHECK constraint, so SQLite cannot ALTER
-- it — this follows the same table-recreate pattern already established for
-- escalations (007, 018) and audit_log (005, 009-013, 015, 016, 019, 023).
--
-- Vocabulary change: 'ended' is retired in favor of 'completed' (existing
-- 'ended' rows are rewritten to 'completed' below); 'active' and 'expired'
-- are unchanged; 'pending' and 'cancelled'/'failed' are newly legal but not
-- yet produced by any code path — 'pending' is reserved for a future
-- created-but-not-yet-active flow, 'failed'/'cancelled' for future explicit
-- failure/cancellation reporting. No existing row can have those statuses.
--
-- failure_code/failure_summary are nullable and only ever populated when a
-- session completes with status='failed', matching the runs table's existing
-- convention exactly (see 006_domain_model_core.sql). ``summary`` is the
-- general completion/final-result note for ANY terminal status (also
-- mirroring runs.summary, added in 026) — Phase 2's "final result summary"
-- requirement.
--
-- ROW ORDER + rowcount assertion follow the same pattern as migration 023.

CREATE TABLE sessions_v27 (
    session_id                  TEXT NOT NULL PRIMARY KEY,
    schema_version               TEXT NOT NULL DEFAULT '1.0',
    project_id                   TEXT NOT NULL,
    external_session_id          TEXT,
    actor_json                   TEXT NOT NULL,
    source                       TEXT NOT NULL,
    status                       TEXT NOT NULL DEFAULT 'active',
    started_at                   TEXT NOT NULL,
    ended_at                     TEXT,
    failure_code                 TEXT,
    failure_summary              TEXT,
    summary                      TEXT,
    metadata_json                TEXT NOT NULL DEFAULT '{}',
    created_at                   TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    owner_agent_id                TEXT,
    project_scope                 TEXT,
    create_idempotency_key        TEXT,
    create_fingerprint            TEXT,
    completion_idempotency_key    TEXT,
    completion_fingerprint        TEXT,
    FOREIGN KEY (project_id) REFERENCES projects (project_id),
    CHECK (status IN ('pending', 'active', 'completed', 'failed', 'cancelled', 'expired'))
);

INSERT INTO sessions_v27 (
    session_id, schema_version, project_id, external_session_id, actor_json,
    source, status, started_at, ended_at, metadata_json, created_at,
    owner_agent_id, project_scope, create_idempotency_key, create_fingerprint,
    completion_idempotency_key, completion_fingerprint
)
SELECT
    session_id, schema_version, project_id, external_session_id, actor_json,
    source,
    CASE status WHEN 'ended' THEN 'completed' ELSE status END,
    started_at, ended_at, metadata_json, created_at,
    owner_agent_id, project_scope, create_idempotency_key, create_fingerprint,
    completion_idempotency_key, completion_fingerprint
FROM sessions
ORDER BY rowid ASC;
-- failure_code/failure_summary/summary are all new columns with no source
-- data — every migrated row gets NULL for them, which the INSERT's implicit
-- column-list omission already produces.

DROP TABLE IF EXISTS temp._m027_rowcount_assert;

CREATE TEMP TABLE _m027_rowcount_assert (
    copied_all INTEGER NOT NULL CHECK (copied_all = 1)
);

INSERT INTO temp._m027_rowcount_assert (copied_all)
SELECT CASE
    WHEN (SELECT COUNT(*) FROM sessions_v27) = (SELECT COUNT(*) FROM sessions)
    THEN 1 ELSE 0
END;

DROP TABLE temp._m027_rowcount_assert;

DROP TABLE sessions;

ALTER TABLE sessions_v27 RENAME TO sessions;

CREATE INDEX IF NOT EXISTS idx_sessions_project_id ON sessions (project_id);
CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions (status);
CREATE UNIQUE INDEX uq_api_sessions_create_key
    ON sessions (owner_agent_id, project_scope, create_idempotency_key)
    WHERE owner_agent_id IS NOT NULL;
CREATE UNIQUE INDEX uq_api_sessions_completion_key
    ON sessions (owner_agent_id, project_scope, completion_idempotency_key)
    WHERE completion_idempotency_key IS NOT NULL;
CREATE INDEX idx_api_sessions_owner
    ON sessions (owner_agent_id, project_scope, session_id);
