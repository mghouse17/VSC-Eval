-- voscus:atomic:rebuild
--
-- Migration 019: distinguish a re-issued capability from a fresh consumption.
--
-- Forward-only. audit_log is hash-chained, so its CHECK vocabulary is widened
-- via the table-recreate pattern established by migrations 005, 009-013, 015
-- and 016 — SQLite cannot ALTER a CHECK constraint.
--
-- ONE change: the event_type CHECK gains 'approval_capability_reissued'.
--
-- WHY A SEPARATE EVENT TYPE, rather than reusing the existing one with a flag.
-- Closing the post-commit capability-mint window (audit Gate 1 item 3) means a
-- crashed attempt can have its capability re-minted from an approval that was
-- already consumed. The first implementation recorded that as a second
-- 'approval_authorization_consumed' carrying recovered_capability_mint=true in
-- metadata. That is accurate only to a reader who opens the metadata. To anyone
-- counting events — which is exactly how you would look for a double-spend —
-- one approval showed two consumption events, making the single safest
-- operation in the subsystem look like the specific failure the subsystem
-- exists to prevent.
--
-- An audit log whose obvious reading is wrong is worse than a coarse one. The
-- count of 'approval_authorization_consumed' per approval must stay <= 1 and
-- mean what it says; re-issue is a different fact and gets a different name.
--
-- NO HASH FORMAT CHANGE. Migration 016 added execution_id to the canonical
-- hashed field list, which was a protocol change (v1 -> v2). This migration adds
-- no column and alters no canonical field, so hash_protocol_version is copied
-- VERBATIM — unlike 016, which deliberately wrote NULL for pre-existing rows.
-- Nulling it here would silently reinterpret every v2 row as v1 and break
-- verification for the whole post-016 chain. execution_id is likewise copied as
-- a real column, not replaced with NULL.
--
-- ROW ORDER IS LOAD-BEARING. The chain is defined by physical insertion order
-- (audit_hash: "chain order = physical insertion order", read via rowid). A bare
-- INSERT ... SELECT does not formally guarantee source scan order, so the copy
-- is explicitly ORDER BY rowid ASC. Reordering would break every previous_hash
-- link even though no row content changed.
--
-- Atomicity: voscus:atomic:rebuild, so the runner disables foreign keys, runs
-- the whole rebuild in one BEGIN IMMEDIATE, executes PRAGMA foreign_key_check
-- before COMMIT, and restores the original pragma value. A failure part-way
-- through leaves the audit ledger untouched.

-- FAIL CLOSED, deliberately. Every clause below is a plain CREATE / INSERT with
-- no IF NOT EXISTS and no OR IGNORE:
--
--   * a leftover audit_log_v10 (from a crash under an older runner) must ABORT
--     this migration, not be silently reused as the destination — its contents
--     are unknown and could be partial;
--   * a conflicting audit_id must ABORT, not be silently dropped. OR IGNORE
--     would discard the row and break the hash chain at that point while
--     reporting success.

CREATE TABLE audit_log_v10 (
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
        'legacy_ledger_migrated',
        -- Migration 019: the capability for an ALREADY-consumed approval was
        -- re-minted after a crash lost the process-local token. Distinct from
        -- consumption, which still happens at most once per approval.
        'approval_capability_reissued'
    ))
);

INSERT INTO audit_log_v10 (
    audit_id, action_id, decision_id, escalation_id, execution_id,
    event_type, actor_type, actor_id, decision,
    triggered_rules_json, risk_scores_json,
    blast_radius_json, human_review_json, metadata_json,
    previous_hash, entry_hash, hash_protocol_version, created_at
)
SELECT
    audit_id, action_id, decision_id, escalation_id, execution_id,
    event_type, actor_type, actor_id, decision,
    triggered_rules_json, risk_scores_json,
    blast_radius_json, human_review_json, metadata_json,
    previous_hash, entry_hash, hash_protocol_version, created_at
FROM audit_log
ORDER BY rowid ASC;

-- In-transaction row-count assertion. SQLite has no RAISE outside a trigger
-- body, so the check is expressed as a CHECK constraint on a scratch temp
-- table: a mismatch violates it, raises sqlite3.IntegrityError, and the atomic
-- runner rolls back the entire rebuild — audit_log is left byte-for-byte as it
-- was and 019 is NOT recorded in schema_migrations.
DROP TABLE IF EXISTS temp._m019_rowcount_assert;

CREATE TEMP TABLE _m019_rowcount_assert (
    copied_all INTEGER NOT NULL CHECK (copied_all = 1)
);

INSERT INTO temp._m019_rowcount_assert (copied_all)
SELECT CASE
    WHEN (SELECT COUNT(*) FROM audit_log_v10) = (SELECT COUNT(*) FROM audit_log)
    THEN 1 ELSE 0
END;

DROP TABLE temp._m019_rowcount_assert;

DROP TABLE audit_log;

ALTER TABLE audit_log_v10 RENAME TO audit_log;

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
