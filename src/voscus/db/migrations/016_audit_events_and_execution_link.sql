-- voscus:atomic:rebuild
--
-- Migration 016: first-class execution linkage + Phase 1 event vocabulary.
--
-- Forward-only. audit_log is a hash-chained table, so its CHECK vocabulary is
-- widened via the table-recreate pattern established by migrations 005, 009-013
-- and 015 — SQLite cannot ALTER a CHECK constraint.
--
-- THREE changes, all of which the audit required:
--
-- 1. execution_id becomes a REAL COLUMN (nullable, foreign key, indexed).
--    Reconciliation and guarded/gateway events previously carried the execution
--    identifier only inside metadata_json, which cannot be joined or indexed and
--    made relational reconstruction of an operation impossible.
--
-- 2. hash_protocol_version becomes a real column. Adding execution_id to the
--    canonical hashed field list CHANGES the hash format, which is a protocol
--    change (see audit_hash.HASH_PROTOCOL_VERSION). Existing rows were hashed
--    under protocol 1 and are copied here BYTE-FOR-BYTE with their original
--    previous_hash/entry_hash and a NULL protocol version, which
--    canonicalize_audit_row() treats as v1. Rows written after this migration
--    record 2. The chain is never rewritten and stays continuously verifiable
--    across the boundary.
--
-- 3. The event_type CHECK gains the Phase 1 vocabulary: approval authorization
--    consumption, the operation-ledger lifecycle, reconciliation resolution,
--    unsafe-payload rejection, and the legacy ledger migration.
--
-- ROW ORDER IS LOAD-BEARING. The hash chain is defined by physical insertion
-- order (audit_hash: "chain order = physical insertion order", read via rowid).
-- A bare INSERT ... SELECT does not formally guarantee the source scan order, so
-- the copy is explicitly ORDER BY rowid ASC. Reordering rows would break every
-- previous_hash link even though no row content changed.
--
-- Atomicity: this file declares voscus:atomic:rebuild, so the runner disables
-- foreign keys, runs the whole rebuild in one BEGIN IMMEDIATE, executes
-- PRAGMA foreign_key_check before COMMIT, and restores the original pragma
-- value. A failure part-way through leaves the audit ledger untouched.

-- FAIL CLOSED, deliberately. Every clause below is a plain CREATE / INSERT with
-- no IF NOT EXISTS and no OR IGNORE:
--
--   * a leftover audit_log_v9 (from a crash under the pre-atomic runner) must
--     ABORT this migration, not be silently reused as the destination — its
--     contents are unknown and could be partial;
--   * a conflicting audit_id must ABORT, not be silently dropped. OR IGNORE
--     would discard the row and break the hash chain at that point while
--     reporting success.
--
-- The row-count assertion after the copy is the backstop: it runs INSIDE the
-- same transaction, so any short copy raises and the runner rolls the whole
-- rebuild back with the original ledger untouched.

CREATE TABLE audit_log_v9 (
    audit_id              TEXT NOT NULL PRIMARY KEY,
    action_id             TEXT,
    decision_id           TEXT,
    escalation_id         TEXT,
    execution_id          TEXT,
    event_type            TEXT NOT NULL,
    actor_type            TEXT NOT NULL,
    actor_id              TEXT NOT NULL,
    decision              TEXT,
    triggered_rules_json  TEXT,
    risk_scores_json      TEXT,
    blast_radius_json     TEXT,
    human_review_json     TEXT,
    metadata_json         TEXT,
    previous_hash         TEXT,
    entry_hash            TEXT,
    hash_protocol_version INTEGER,
    created_at            TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (action_id)     REFERENCES actions (action_id),
    FOREIGN KEY (decision_id)   REFERENCES decisions (decision_id),
    FOREIGN KEY (escalation_id) REFERENCES escalations (escalation_id),
    FOREIGN KEY (execution_id)  REFERENCES executions (execution_id),
    CHECK (actor_type IN ('agent', 'human', 'system', 'admin')),
    CHECK (hash_protocol_version IS NULL OR hash_protocol_version IN (1, 2)),
    CHECK (event_type IN (
        'action_recorded',
        'decision_recorded',
        'escalation_created',
        'escalation_resolved',
        'policy_reloaded',
        'human_review_recorded',
        'execution_recorded',
        'execution_transitioned',
        'execution_transition_rejected',
        'execution_reconciliation_attempted',
        'guarded_fs_preflight_rejected',
        'guarded_fs_evaluated',
        'guarded_fs_blocked',
        'guarded_fs_authorization_required',
        'guarded_fs_execution_started',
        'guarded_fs_executed',
        'guarded_fs_failed',
        'guarded_shell_preflight_rejected',
        'guarded_shell_evaluated',
        'guarded_shell_blocked',
        'guarded_shell_authorization_required',
        'guarded_shell_execution_started',
        'guarded_shell_executed',
        'guarded_shell_failed',
        'guarded_git_preflight_rejected',
        'guarded_git_evaluated',
        'guarded_git_blocked',
        'guarded_git_authorization_required',
        'guarded_git_execution_started',
        'guarded_git_executed',
        'guarded_git_failed',
        'github_gateway_preflight_rejected',
        'github_gateway_evaluated',
        'github_gateway_blocked',
        'github_gateway_authorization_required',
        'github_gateway_execution_started',
        'github_gateway_forwarded',
        'github_gateway_succeeded',
        'github_gateway_failed',
        'approval_expired',
        -- Phase 1 additions (migration 016)
        'approval_authorization_consumed',
        'approval_authorization_superseded',
        'operation_ledger_claimed',
        'operation_ledger_responded',
        'operation_ledger_replayed',
        'operation_ledger_resumed',
        'operation_ledger_released',
        'operation_ledger_fenced',
        'operation_ledger_abandoned',
        'operation_ledger_restarted',
        'execution_reconciliation_resolved',
        'payload_rejected_unsafe',
        'legacy_ledger_migrated'
    ))
);

INSERT INTO audit_log_v9 (
    audit_id, action_id, decision_id, escalation_id, execution_id,
    event_type, actor_type, actor_id, decision,
    triggered_rules_json, risk_scores_json,
    blast_radius_json, human_review_json, metadata_json,
    previous_hash, entry_hash, hash_protocol_version, created_at
)
SELECT
    audit_id, action_id, decision_id, escalation_id, NULL,
    event_type, actor_type, actor_id, decision,
    triggered_rules_json, risk_scores_json,
    blast_radius_json, human_review_json, metadata_json,
    previous_hash, entry_hash, NULL, created_at
FROM audit_log
ORDER BY rowid ASC;

-- In-transaction row-count assertion. SQLite has no RAISE outside a trigger
-- body, so the check is expressed as a CHECK constraint on a scratch temp
-- table: a mismatch violates it, raises sqlite3.IntegrityError, and the atomic
-- runner rolls back the entire rebuild — audit_log is left byte-for-byte as it
-- was and 016 is NOT recorded in schema_migrations.
--
-- Temp tables are transactional on this connection, so the scratch table
-- disappears with the rollback. DROP ... IF EXISTS first is insurance against a
-- connection that somehow retained one from an earlier aborted attempt.
DROP TABLE IF EXISTS temp._m016_rowcount_assert;

CREATE TEMP TABLE _m016_rowcount_assert (
    copied_all INTEGER NOT NULL CHECK (copied_all = 1)
);

INSERT INTO temp._m016_rowcount_assert (copied_all)
SELECT CASE
    WHEN (SELECT COUNT(*) FROM audit_log_v9) = (SELECT COUNT(*) FROM audit_log)
    THEN 1 ELSE 0
END;

DROP TABLE temp._m016_rowcount_assert;

DROP TABLE audit_log;

ALTER TABLE audit_log_v9 RENAME TO audit_log;

CREATE INDEX IF NOT EXISTS idx_audit_action_id    ON audit_log (action_id);
CREATE INDEX IF NOT EXISTS idx_audit_decision_id  ON audit_log (decision_id);
CREATE INDEX IF NOT EXISTS idx_audit_execution_id ON audit_log (execution_id);
CREATE INDEX IF NOT EXISTS idx_audit_event_type   ON audit_log (event_type);
CREATE INDEX IF NOT EXISTS idx_audit_actor_id     ON audit_log (actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_created_at   ON audit_log (created_at);

CREATE TRIGGER IF NOT EXISTS prevent_audit_log_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS prevent_audit_log_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
