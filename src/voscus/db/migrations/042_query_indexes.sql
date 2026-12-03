-- voscus:atomic
--
-- Migration 042: cursor sort keys become structurally readable, and the scoped
-- read paths get indexes matching the exact shapes they query.
--
-- WHY NOW. Chunk C builds keyset pagination on top of the identity and
-- timestamp guarantees migration 041 installed. Keyset pagination has one
-- failure mode that data alone can cause, and it is silent: if a sort key
-- normalizes to NULL, the boundary predicate `normalized < ?` evaluates to NULL
-- -- which SQLite treats as false -- so the row is EXCLUDED from every page
-- after the first. Under DESC ordering NULLs sort last, so such a row is
-- reachable only if page one happens to run to the end. It does not error, it
-- does not warn; the record simply stops appearing. That is data loss dressed
-- as a query result, and it is what section 1 exists to prevent.
--
-- WHAT THIS IS NOT. No column is added, no table is rebuilt, no stored value is
-- rewritten. Triggers and indexes only, following the additive pattern of 037,
-- 038, 040 and 041. Historical rows keep their bytes.
--
-- NOT NULL IS NOT ENOUGH, AND NEITHER IS A PREFLIGHT. Every column guarded below
-- is already NOT NULL, but NOT NULL prevents ABSENCE, not malformed text:
-- `created_at = 'not-a-time'` satisfies it and still normalizes to NULL. A
-- preflight alone is likewise insufficient -- it validates only the rows that
-- exist when it runs, leaving every later INSERT free to write an unreadable
-- value. So both are installed: a preflight for history, a BEFORE INSERT guard
-- for the future.
--
-- WHY INSERT ONLY, AND THE DEPENDENCY THAT MAKES THAT SAFE. Every column guarded
-- here is already immutable -- projects.created_at by 039, and sessions/runs/
-- actions/escalations by 041 -- so no post-insert rewrite can introduce a
-- malformed value and an UPDATE guard would be dead code. **That is a
-- dependency, not a coincidence.** If a later migration relaxes one of those
-- immutability triggers by name, it must add the matching UPDATE guard here in
-- the same change, or this invariant silently reopens.
--
-- THE ORDERING EXPRESSION IS SHARED, VERBATIM. The indexes below are built on
-- strftime('%Y-%m-%d %H:%M:%f', <column>), which is exactly
-- voscus.db.listing.NORMALIZED_INSTANT. SQLite matches expression indexes
-- STRUCTURALLY: a difference of one space between the DDL here and the SQL the
-- repository emits means the index is silently never used and every list query
-- degrades to a full scan, with no error anywhere. A test asserts this file
-- contains the constant's exact rendering per indexed column.
--
-- A TEXT INDEX ON A TIMESTAMP COLUMN WOULD NOT GIVE CHRONOLOGICAL ORDER. Stored
-- timestamps are two shapes -- ISO-8601 with an offset, and the space-separated
-- 'YYYY-MM-DD HH:MM:SS' that DEFAULT CURRENT_TIMESTAMP writes. Indexing the raw
-- column would order them by punctuation (' ' is 0x20, 'T' is 0x54), so a
-- space-form 14:00 would sort before an ISO 13:00. Only the normalized
-- expression is indexed, and no claim is made for the plain column.
--
-- THE RISK EXPRESSION IS GUARDED, AND HAS TO BE. json_extract() RAISES on
-- malformed JSON rather than returning NULL, so `CREATE INDEX ... (json_extract
-- (risk_scores_json, '$.overall_risk'))` FAILS TO BUILD if any decisions row
-- holds a malformed document -- aborting this migration on exactly the databases
-- that most need care. The nested CASE below (voscus.db.listing.RISK_BAND_EXPR)
-- yields NULL for every invalid form instead. It is nested rather than a flat
-- `json_valid(...) AND json_type(...)` because SQLite does not guarantee AND
-- evaluation order, and CASE is documented as lazy.
--
-- COST. Roughly a dozen indexes over tables whose write paths are single-row
-- governed mutations, so the added write amplification is small and bounded;
-- the reads they serve are the ones a UI issues per page. Two of them
-- (idx_decisions_session_id, idx_executions_session_id) fix an existing full
-- scan: session_id has been an unindexed linkage column on both tables since
-- migration 033, so deriving a Session's activity scanned them end to end.

-- ---------------------------------------------------------------------------
-- 1. Preflight: every cursor sort key must already be readable as an instant.
--    Temp-table CHECK pattern of migrations 023, 027, 031, 040 and 041; the
--    table is named for its failure so the raised IntegrityError says why.
-- ---------------------------------------------------------------------------

DROP TABLE IF EXISTS temp._m042_ABORT_unreadable_cursor_sort_key;

CREATE TEMP TABLE _m042_ABORT_unreadable_cursor_sort_key (
    every_sort_key_is_readable INTEGER NOT NULL CHECK (every_sort_key_is_readable = 1)
);

-- Each arm names one cursor sort key. strftime() returns NULL for a value
-- SQLite cannot interpret, which is precisely the condition that would make a
-- row unreachable behind a cursor boundary.
INSERT INTO temp._m042_ABORT_unreadable_cursor_sort_key (every_sort_key_is_readable)
SELECT CASE WHEN NOT EXISTS (
    SELECT 1 FROM projects
     WHERE created_at IS NOT NULL
       AND strftime('%Y-%m-%d %H:%M:%f', created_at) IS NULL
    UNION ALL
    SELECT 1 FROM sessions
     WHERE started_at IS NOT NULL
       AND strftime('%Y-%m-%d %H:%M:%f', started_at) IS NULL
    UNION ALL
    SELECT 1 FROM runs
     WHERE created_at IS NOT NULL
       AND strftime('%Y-%m-%d %H:%M:%f', created_at) IS NULL
    UNION ALL
    SELECT 1 FROM actions
     WHERE created_at IS NOT NULL
       AND strftime('%Y-%m-%d %H:%M:%f', created_at) IS NULL
    UNION ALL
    SELECT 1 FROM escalations
     WHERE created_at IS NOT NULL
       AND strftime('%Y-%m-%d %H:%M:%f', created_at) IS NULL
) THEN 1 ELSE 0 END;

DROP TABLE temp._m042_ABORT_unreadable_cursor_sort_key;

-- ---------------------------------------------------------------------------
-- 2. Every new row's cursor sort key must be readable.
--
--    Bare CREATE TRIGGER, not IF NOT EXISTS: restart safety comes from the
--    runner's version skip, and a silently-skipped guard would fail open. Same
--    rubric as 040 and 041.
-- ---------------------------------------------------------------------------

CREATE TRIGGER projects_created_at_is_sortable
BEFORE INSERT ON projects
WHEN NEW.created_at IS NULL
  OR strftime('%Y-%m-%d %H:%M:%f', NEW.created_at) IS NULL
BEGIN
    SELECT RAISE(ABORT, 'a project created_at must be a readable time');
END;

CREATE TRIGGER sessions_started_at_is_sortable
BEFORE INSERT ON sessions
WHEN NEW.started_at IS NULL
  OR strftime('%Y-%m-%d %H:%M:%f', NEW.started_at) IS NULL
BEGIN
    SELECT RAISE(ABORT, 'a session started_at must be a readable time');
END;

CREATE TRIGGER runs_created_at_is_sortable
BEFORE INSERT ON runs
WHEN NEW.created_at IS NULL
  OR strftime('%Y-%m-%d %H:%M:%f', NEW.created_at) IS NULL
BEGIN
    SELECT RAISE(ABORT, 'a run created_at must be a readable time');
END;

CREATE TRIGGER actions_created_at_is_sortable
BEFORE INSERT ON actions
WHEN NEW.created_at IS NULL
  OR strftime('%Y-%m-%d %H:%M:%f', NEW.created_at) IS NULL
BEGIN
    SELECT RAISE(ABORT, 'an action created_at must be a readable time');
END;

CREATE TRIGGER escalations_created_at_is_sortable
BEFORE INSERT ON escalations
WHEN NEW.created_at IS NULL
  OR strftime('%Y-%m-%d %H:%M:%f', NEW.created_at) IS NULL
BEGIN
    SELECT RAISE(ABORT, 'an approval created_at must be a readable time');
END;

-- ---------------------------------------------------------------------------
-- 3. Linkage indexes that were missing.
--
--    session_id has been a linkage column on decisions and executions since
--    migration 033 with no index, so session_last_activity_at full-scanned both
--    tables on every call. These are plain single-column indexes because that is
--    the shape the activity derivation uses -- an equality join on session_id
--    with no ordering of its own.
-- ---------------------------------------------------------------------------

CREATE INDEX idx_decisions_session_id  ON decisions  (session_id);
CREATE INDEX idx_executions_session_id ON executions (session_id);

-- ---------------------------------------------------------------------------
-- 4. Scoped list indexes.
--
--    COLUMN ORDER IS NOT COSMETIC, AND THE RULE IS NOT "FILTERS FIRST".
--    Keyset pagination scales only because the index supplies the ORDER BY; if
--    it does not, SQLite sorts the whole scoped result to return one page, and
--    the cost grows with the data rather than the page. An OPTIONAL equality
--    column placed BETWEEN the scope columns and the sort expression breaks
--    exactly that: a query that omits it can no longer use the index for
--    ordering. (An earlier draft of this migration put `status` there, and every
--    unfiltered list silently acquired a sort step.)
--
--    So the order is: columns that are ALWAYS present, then the normalized sort
--    expression, then the tiebreak id, then OPTIONAL equality columns -- which
--    still narrow the scan as covering-index residuals without a table lookup.
--
--    Verified per query shape with EXPLAIN QUERY PLAN; the tests assert the
--    absence of a sort step, not merely that the index is named.
--
--    Direction is spelled on the sort and tiebreak columns because these indexes
--    exist to satisfy ORDER BY. Projects and Sessions are ASC (their endpoints
--    are, and were before this chunk); Runs, Actions and Approvals are DESC.

-- Projects: operator list, oldest first. Ordering-first because GET /projects
-- applies no default state filter; `status` narrows residually.
CREATE INDEX idx_projects_created
    ON projects (strftime('%Y-%m-%d %H:%M:%f', created_at), project_id, status);

-- Sessions, agent-owned: both ownership dimensions are always present.
CREATE INDEX idx_sessions_agent_scoped_started
    ON sessions (
        project_id, owner_agent_id,
        strftime('%Y-%m-%d %H:%M:%f', started_at), session_id,
        status
    );

-- Sessions, operator: Project scope across agents. Not a redundant prefix of the
-- index above -- owner_agent_id sits second there, so an operator query that does
-- not constrain it cannot use that index for ordering.
CREATE INDEX idx_sessions_project_scoped_started
    ON sessions (
        project_id,
        strftime('%Y-%m-%d %H:%M:%f', started_at), session_id,
        status, owner_agent_id
    );

-- Runs, agent-owned. created_at is the sort key, not started_at: started_at is
-- NULLABLE for legacy PENDING Runs, and a nullable sort key is exactly the
-- unreachable-row defect section 1 guards against. session_id follows the
-- tiebreak so "my runs" and "my runs in this session" share one index.
CREATE INDEX idx_runs_agent_scoped_created
    ON runs (
        project_id, owner_agent_id,
        strftime('%Y-%m-%d %H:%M:%f', created_at) DESC, run_id DESC,
        session_id, status
    );

-- Runs, operator: Project scope, optionally narrowed to one Session.
CREATE INDEX idx_runs_project_scoped_created
    ON runs (
        project_id,
        strftime('%Y-%m-%d %H:%M:%f', created_at) DESC, run_id DESC,
        session_id, status
    );

-- Actions within one Run -- the timeline-shaped read, where run_id is always
-- present and therefore belongs before the sort expression.
CREATE INDEX idx_actions_run_scoped_created
    ON actions (
        project_id, run_id,
        strftime('%Y-%m-%d %H:%M:%f', created_at) DESC, action_id DESC,
        session_id
    );

-- Actions across a Project, with the optional agent and type filters residual.
CREATE INDEX idx_actions_project_scoped_created
    ON actions (
        project_id,
        strftime('%Y-%m-%d %H:%M:%f', created_at) DESC, action_id DESC,
        agent_id, action_type
    );

-- Decisions reached from an Action, with outcome and the guarded risk band.
-- Serves the EXISTS subquery behind the decision/risk_level filters. No sort
-- expression: the subquery tests existence and never orders.
CREATE INDEX idx_decisions_action_outcome_risk
    ON decisions (
        action_id, decision,
        CASE WHEN json_valid(risk_scores_json) THEN CASE
        WHEN json_type(risk_scores_json, '$.overall_risk') IN ('real', 'integer')
        AND json_extract(risk_scores_json, '$.overall_risk') BETWEEN 0.0 AND 1.0
        THEN json_extract(risk_scores_json, '$.overall_risk') END END
    );

-- Executions by hierarchy position and status, for scoped composition.
CREATE INDEX idx_executions_scoped_status
    ON executions (project_id, run_id, status);

-- Approvals: GET /approvals, newest first.
--
-- STATUS FIRST HERE, AGAINST THE RULE ABOVE, AND DELIBERATELY. The route
-- defaults to status=pending, so the filter is near-always present AND highly
-- selective: pending approvals are a small, shrinking minority of the table.
-- Ordering-first would walk every resolved approval to fill one page of pending
-- ones. The documented cost is that an explicit cross-status listing sorts;
-- that is the rare query, and it is bounded by the page limit.
CREATE INDEX idx_escalations_status_created
    ON escalations (
        status, strftime('%Y-%m-%d %H:%M:%f', created_at) DESC, escalation_id DESC
    );

-- Relationships: parent and child lookups, both Project-scoped. The existing
-- 035 indexes are single-column (from/to/project separately), so neither serves
-- a scoped lookup without a second probe.
CREATE INDEX idx_action_relationships_project_child
    ON action_relationships (project_id, relationship_type, to_action_id);

CREATE INDEX idx_action_relationships_project_parent
    ON action_relationships (project_id, relationship_type, from_action_id);
