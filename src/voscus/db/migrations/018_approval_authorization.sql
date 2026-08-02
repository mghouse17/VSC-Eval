-- voscus:atomic:rebuild
--
-- Migration 018: approval authorization becomes verifiable and single-use.
--
-- Audit Gate 1 items 1-3. Until now an approval could not be checked at
-- authorization time even if someone wanted to:
--
--   * reviewer PROVENANCE existed only inside audit_log.human_review_json, so
--     there was no way to tell an authenticated operator from a self-asserted
--     string without parsing the audit trail;
--   * CONDITIONS were accepted by the API, modelled on Approval, and stored
--     nowhere;
--   * the POLICY the decision was made under was not recorded on the approval,
--     so an approval granted under one policy could be spent under another;
--   * nothing recorded whether an approval had already been SPENT, so the same
--     approval could authorize any number of executions.
--
-- A rebuild rather than ALTER: the new columns carry CHECK constraints and
-- SQLite cannot alter a constraint. Every existing index, foreign key and CHECK
-- is preserved, and the runner's atomic:rebuild mode runs PRAGMA
-- foreign_key_check before COMMIT.
--
-- LEGACY ROWS FAIL CLOSED. Every escalation that exists when this migration
-- runs predates authenticated provenance and policy binding. There is no way to
-- show retroactively that it passed checks that did not exist, so all of them
-- are marked superseded and can never authorize an execution again. They remain
-- fully readable and auditable.
--
-- authorization_execution_id has a foreign key to executions(execution_id).
-- That is load-bearing, not decorative: it forces consumption to happen AFTER
-- the execution row exists, which is why AgentRuntime's transaction runs
-- create execution -> authorize execution -> consume approval, in that order.

CREATE TABLE escalations_v3 (
    escalation_id   TEXT NOT NULL PRIMARY KEY,
    schema_version   TEXT NOT NULL DEFAULT '1.0',
    decision_id      TEXT NOT NULL,
    project_id       TEXT,
    role             TEXT NOT NULL,
    urgency          TEXT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'pending',
    reviewer         TEXT,
    review_outcome   TEXT,
    reason           TEXT,
    expires_at       TEXT,
    created_at       TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    resolved_at      TEXT,

    -- Reviewer provenance, promoted out of audit metadata so authorization can
    -- actually check it. Only 'api_authenticated' may authorize an execution;
    -- the self-asserted sources are recorded but refused at consumption.
    identity_source  TEXT,

    -- Conditions, persisted so they can be verified. Voscus has no condition
    -- evaluator, so a non-empty value fails closed at consumption.
    conditions_json  TEXT,

    -- The policy the underlying decision was evaluated under.
    policy_version   TEXT,

    -- Single-use authorization. NULL consumed_at means unspent.
    authorization_consumed_at        TEXT,
    authorization_capability_id      TEXT,
    authorization_execution_id       TEXT,
    authorization_superseded_at      TEXT,
    authorization_superseded_reason  TEXT,

    FOREIGN KEY (decision_id) REFERENCES decisions (decision_id),
    FOREIGN KEY (project_id) REFERENCES projects (project_id),
    FOREIGN KEY (authorization_execution_id) REFERENCES executions (execution_id),
    CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'cancelled')),
    CHECK (urgency IN ('low', 'medium', 'high', 'critical')),
    CHECK (review_outcome IS NULL OR review_outcome IN ('approved', 'rejected')),
    CHECK (identity_source IS NULL OR identity_source IN (
        'api_authenticated',
        'api_self_asserted',
        'api_shared_credential',
        'cli_self_asserted'
    )),
    -- A consumed authorization must say what consumed it.
    CHECK (authorization_consumed_at IS NULL
           OR (authorization_capability_id IS NOT NULL
               AND authorization_execution_id IS NOT NULL)),
    -- Superseded and consumed are mutually exclusive: an approval that was
    -- already spent cannot later be invalidated, and vice versa.
    CHECK (authorization_consumed_at IS NULL
           OR authorization_superseded_at IS NULL),
    CHECK (authorization_superseded_at IS NULL
           OR authorization_superseded_reason IS NOT NULL)
);

INSERT INTO escalations_v3 (
    escalation_id, schema_version, decision_id, project_id, role, urgency,
    status, reviewer, review_outcome, reason, expires_at, created_at,
    resolved_at,
    identity_source, conditions_json, policy_version,
    authorization_consumed_at, authorization_capability_id,
    authorization_execution_id,
    authorization_superseded_at, authorization_superseded_reason
)
SELECT
    escalation_id, schema_version, decision_id, project_id, role, urgency,
    status, reviewer, review_outcome, reason, expires_at, created_at,
    resolved_at,
    -- Provenance is unknown for pre-existing rows. NULL, not a guess.
    NULL, NULL, NULL,
    NULL, NULL, NULL,
    -- Fail closed on history: superseded at migration time.
    CURRENT_TIMESTAMP, 'legacy_approval_without_authenticated_provenance'
FROM escalations
ORDER BY rowid ASC;

-- In-transaction row-count assertion. SQLite has no RAISE outside a trigger
-- body, so the check is a CHECK constraint on a scratch temp table: a mismatch
-- raises sqlite3.IntegrityError and the atomic runner rolls the whole rebuild
-- back with escalations left exactly as it was.
DROP TABLE IF EXISTS temp._m018_rowcount_assert;

CREATE TEMP TABLE _m018_rowcount_assert (
    copied_all INTEGER NOT NULL CHECK (copied_all = 1)
);

INSERT INTO temp._m018_rowcount_assert (copied_all)
SELECT CASE
    WHEN (SELECT COUNT(*) FROM escalations_v3) = (SELECT COUNT(*) FROM escalations)
    THEN 1 ELSE 0
END;

DROP TABLE temp._m018_rowcount_assert;

DROP TABLE escalations;

ALTER TABLE escalations_v3 RENAME TO escalations;

CREATE INDEX IF NOT EXISTS idx_escalations_decision_id ON escalations (decision_id);
CREATE INDEX IF NOT EXISTS idx_escalations_status      ON escalations (status);
CREATE INDEX IF NOT EXISTS idx_escalations_urgency     ON escalations (urgency);
CREATE INDEX IF NOT EXISTS idx_escalations_created_at  ON escalations (created_at);
CREATE INDEX IF NOT EXISTS idx_escalations_project_id  ON escalations (project_id);

-- Consumption looks up by (escalation_id) via the primary key; this index
-- serves the operator/reconciliation queries that scan for unspent approvals.
CREATE INDEX IF NOT EXISTS idx_escalations_authorization
    ON escalations (authorization_consumed_at, authorization_superseded_at);
