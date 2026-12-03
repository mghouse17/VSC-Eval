-- voscus:atomic
--
-- Migration 043: one index serving the per-Session Run questions that
-- `GET /sessions` now asks for every row of a page.
--
-- WHY NOW. The Session list gained a child summary: how many Runs this agent
-- owns under each listed Session, how many of those are still open, and which
-- open one is newest. All three are asked once per page, for every Session on
-- it. Without an index shaped for them, the newest-open-Run pick searched `runs`
-- by `owner_agent_id` alone -- through `uq_api_runs_create_key`, an index that
-- exists for idempotency, not for this -- and then sorted the result:
--
--     SEARCH runs USING INDEX uq_api_runs_create_key (owner_agent_id=?)
--     USE TEMP B-TREE FOR ORDER BY
--
-- A temp B-tree means the cost grows with how many Runs the agent has ever
-- created, not with the page. That is the defect this migration removes, and
-- the query-plan test asserts the absence of the sort step rather than merely
-- naming the index -- an index can be picked for the equality terms while
-- SQLite still sorts separately.
--
-- WHAT THIS IS NOT. No column, no table rebuild, no rewritten value. One index,
-- following the additive pattern of 042.
--
-- COLUMN ORDER, AND WHY `status` COMES LAST. The rule 042 states applies here
-- and the first draft of this index broke it: `status` was placed before the
-- ordering columns, which produced
-- `USE TEMP B-TREE FOR LAST 2 TERMS OF ORDER BY`. An equality column ahead of
-- the sort expression splits the index into one ordered run per matching
-- status value, and "open" is a SET of statuses (`pending`, `running`), so
-- there is no single ordered stream left for SQLite to walk. The scope columns
-- -- always present, always equality -- come first; the sort expression and
-- tiebreak follow in the order and DIRECTION the query uses; `status` trails as
-- a residual that still narrows the scan without a table lookup.
--
-- THE ORDERING EXPRESSION IS SHARED, VERBATIM. `strftime('%Y-%m-%d %H:%M:%f',
-- created_at)` is exactly voscus.db.listing.NORMALIZED_INSTANT, and SQLite
-- matches expression indexes STRUCTURALLY. A one-character divergence between
-- this DDL and the SQL the repository emits leaves both artifacts individually
-- correct and the query a full scan plus a sort. The repository deliberately
-- does not alias the `runs` table in that statement for the same reason.
--
-- WHAT IS NOT ADDED, AND WHY. The completion guard
-- (`SessionRunLifecycleService._refuse_open_executions`) asks whether any
-- descendant Execution is unresolved, across three linkage paths joined by OR.
-- Measured on a migrated database, each branch already resolves through an
-- existing index -- `idx_runs_session_id`, `idx_actions_session_id`,
-- `idx_executions_session_id`/`_action_id` -- so a new
-- `executions (session_id, status)` index was measured, found not to change the
-- plan, and is NOT shipped. An index no query plan chooses is dead weight that
-- every future INSERT pays for.
--
-- `idx_runs_session_id` (migration 006) is deliberately KEPT even though it is
-- now a prefix of the index below. The guard queries `runs` by `session_id`
-- with no agent dimension, and dropping an index is a separate decision with
-- its own blast radius.

CREATE INDEX idx_runs_session_active
    ON runs (
        session_id, owner_agent_id,
        strftime('%Y-%m-%d %H:%M:%f', created_at) DESC, run_id DESC,
        status
    );
