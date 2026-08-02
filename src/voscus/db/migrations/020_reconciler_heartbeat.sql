-- voscus:atomic
-- Migration 020: reconciler health state belongs to the application schema.
--
-- The reconciler is deliberately a non-migrating process.  Creating this table
-- in Reconciler.__init__ allowed even `--health` to mutate an old or partially
-- upgraded database before require_schema() ran.  The web migration owner now
-- creates it, and every reconciler command gates on this migration first.

CREATE TABLE reconciler_heartbeat (
    id               INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
    last_success_at  TEXT,
    last_result_json TEXT
);
