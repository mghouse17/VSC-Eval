-- voscus:atomic:rebuild
--
-- Migration 031: separate Project *identity* from the caller-supplied Project
-- *lookup key*, and turn the agent binding into a real grant.
--
-- Phase 2 contract (docs/phase2-scope.md §10.2, §10.6):
--
--   project_key  ──resolution──▶  project_id
--
--   project_key  a caller-facing lookup key. NOT an authorization subject and
--                NOT a foreign-key identity. Historically called
--                "project_scope" and carried by the misleadingly named
--                X-Voscus-Project-ID header.
--   project_id   the immutable Voscus-generated Project identity. The sole
--                foreign-key target and the sole authorization subject.
--
-- Two structural changes:
--
-- 1. NEW TABLE project_keys — the key → id resolution table.
--
--    Cardinality is deliberately ASYMMETRIC (design decision D7):
--      * one project_key resolves to EXACTLY ONE Project — guaranteed by
--        project_key being the PRIMARY KEY;
--      * one Project may carry SEVERAL keys — there is deliberately NO UNIQUE
--        constraint on project_keys.project_id.
--    That asymmetry is what lets a Project be aliased, and lets a historical
--    key keep resolving after a rename, without minting a duplicate Project.
--    Do NOT "tidy up" by adding UNIQUE(project_id): a test asserts its absence.
--
-- 2. REBUILD api_project_scopes — dropping its UNIQUE on project_id.
--
--    That UNIQUE meant one Project could bind to exactly one (agent, scope)
--    pair, so two agents could never share a Project — which contradicts
--    "Project is the principal workspace boundary". Without it the table
--    becomes what it always should have been: an agent → Project GRANT table.
--    Its (agent_id, project_scope) shape is unchanged, so recovery.py's
--    _bridged_project and automatic_recovery.py's _DUE_CANDIDATES_SQL keep
--    working byte-for-byte.
--
-- PREFLIGHT (design decision D9) — this migration FAILS CLOSED on historical
-- collisions, and that is expected to be the normal upgrade path, not a rare
-- edge case. Under the old model the scope namespace was AGENT-RELATIVE, so
-- this was entirely legal:
--
--     agent_A + "production"  ->  project UUID A
--     agent_B + "production"  ->  project UUID B
--
-- A global project_key cannot represent both. Note that every agent which ever
-- ran without the header got its own auto-created Project under the
-- '__default__' sentinel, so ANY deployment with two or more agents collides
-- immediately.
--
-- There is no safe automatic resolution: any generated compatibility key would
-- change what existing callers must send. The migration therefore refuses to
-- pick a winner — by rowid or by anything else — and requires a deliberate
-- human decision first. Run
--
--     python scripts/check_project_key_collisions.py --db <path>
--
-- which reports each colliding key with every candidate Project's id, name,
-- creator, creation time, granted agents, and bound record counts, so the
-- surviving mapping can be chosen without querying SQLite by hand.
--
-- Forward-only. No project_id is ever rewritten and no Project row is deleted.

-- ---------------------------------------------------------------------------
-- Preflight: refuse to migrate while any project_scope maps to >1 project_id.
-- Follows the temp-table CHECK assertion pattern established by migrations 023
-- and 027. The temp table is named for the failure so the raised
-- IntegrityError identifies the cause without a lookup.
-- ---------------------------------------------------------------------------

DROP TABLE IF EXISTS temp._m031_ABORT_project_scope_maps_to_multiple_projects;

CREATE TEMP TABLE _m031_ABORT_project_scope_maps_to_multiple_projects (
    every_project_scope_maps_to_one_project INTEGER NOT NULL
        CHECK (every_project_scope_maps_to_one_project = 1)
);

INSERT INTO temp._m031_ABORT_project_scope_maps_to_multiple_projects (
    every_project_scope_maps_to_one_project
)
SELECT CASE WHEN NOT EXISTS (
    SELECT 1 FROM api_project_scopes
    GROUP BY project_scope
    HAVING COUNT(DISTINCT project_id) > 1
) THEN 1 ELSE 0 END;

DROP TABLE temp._m031_ABORT_project_scope_maps_to_multiple_projects;

-- ---------------------------------------------------------------------------
-- 1. project_keys — caller-facing key → durable identity.
-- ---------------------------------------------------------------------------

CREATE TABLE project_keys (
    project_key             TEXT NOT NULL PRIMARY KEY,
    project_id              TEXT NOT NULL,
    created_by              TEXT NOT NULL,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    create_idempotency_key  TEXT,
    create_fingerprint      TEXT,
    FOREIGN KEY (project_id) REFERENCES projects (project_id),
    CHECK (length(project_key) > 0)
    -- Deliberately NO UNIQUE (project_id): see D7 above.
);

CREATE INDEX idx_project_keys_project_id ON project_keys (project_id);

CREATE UNIQUE INDEX uq_project_keys_create_key
    ON project_keys (create_idempotency_key)
    WHERE create_idempotency_key IS NOT NULL;

-- ---------------------------------------------------------------------------
-- 2. api_project_scopes — rebuilt as a pure agent → Project grant table.
--    Identical to 026 except the UNIQUE on project_id is gone.
-- ---------------------------------------------------------------------------

CREATE TABLE api_project_scopes_v31 (
    agent_id       TEXT NOT NULL,
    project_scope  TEXT NOT NULL,
    project_id     TEXT NOT NULL,
    created_at     TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (agent_id, project_scope),
    FOREIGN KEY (project_id) REFERENCES projects (project_id)
);

INSERT INTO api_project_scopes_v31 (agent_id, project_scope, project_id, created_at)
SELECT agent_id, project_scope, project_id, created_at
FROM api_project_scopes
ORDER BY rowid ASC;

DROP TABLE IF EXISTS temp._m031_rowcount_assert;

CREATE TEMP TABLE _m031_rowcount_assert (
    copied_all INTEGER NOT NULL CHECK (copied_all = 1)
);

INSERT INTO temp._m031_rowcount_assert (copied_all)
SELECT CASE
    WHEN (SELECT COUNT(*) FROM api_project_scopes_v31)
       = (SELECT COUNT(*) FROM api_project_scopes)
    THEN 1 ELSE 0
END;

DROP TABLE temp._m031_rowcount_assert;

DROP TABLE api_project_scopes;

ALTER TABLE api_project_scopes_v31 RENAME TO api_project_scopes;

CREATE INDEX idx_api_project_scopes_project_id
    ON api_project_scopes (project_id);

-- ---------------------------------------------------------------------------
-- 3. Backfill project_keys from the (now proven collision-free) bindings.
--    Every historical auto-created Project keeps resolving under the same key
--    its agents already send. created_by records the earliest granted agent
--    purely as provenance for a row nobody explicitly created.
-- ---------------------------------------------------------------------------

INSERT INTO project_keys (project_key, project_id, created_by, created_at)
SELECT
    s.project_scope,
    MIN(s.project_id),
    MIN(s.agent_id),
    MIN(s.created_at)
FROM api_project_scopes AS s
GROUP BY s.project_scope;
