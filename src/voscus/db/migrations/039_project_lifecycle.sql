-- voscus:atomic:rebuild
--
-- Migration 039: Project lifecycle mutations -- update and archive.
--
-- Forward-only. audit_log is hash-chained, so its CHECK vocabulary is widened
-- via the table-recreate pattern established by migrations 005, 009-013, 015,
-- 016, 019, 023, 028, 032, 034 and 036 -- SQLite cannot ALTER a CHECK
-- constraint.
--
-- THE SOURCE FOR THE CHECK LIST IS MIGRATION 036, NOT 032. 036 is the most
-- recent audit_log rebuild. Copying 032's list -- the last one that mentioned
-- Projects -- would silently drop 'hierarchy_link_rejected' (034) and
-- 'action_relationship_recorded' (036). On a database already holding rows of
-- those types the CHECK would fail and this atomic rebuild would roll back; on
-- one holding none it would succeed with a NARROWED vocabulary and the next
-- writer of either type would fail at runtime. tests/
-- test_migration_039_project_lifecycle.py seeds both types before applying
-- this migration for exactly that reason.
--
-- TWO changes:
--
-- 1. the event_type CHECK gains 'project_updated' and 'project_archived'.
--    No hash field changes, no new columns.
--
--    Like the 028 and 032 events, a Project mutation is not an Action: it
--    carries no action_id/decision_id/escalation_id/execution_id, and
--    project_id / changed field names / old+new status ride in metadata_json
--    (see audit_linkage.py).
--
-- 2. two immutability triggers on `projects`, which until now was the only
--    table in the hierarchy with none. Modelled on sessions_actor_is_immutable
--    (037): same-value updates stay a permitted no-op because the comparison is
--    IS NOT rather than an unconditional abort.
--
--    These guard identity and direction. They deliberately do NOT compel an
--    audit append -- a SQLite trigger cannot write a hash-chained row -- so the
--    "every lifecycle mutation carries canonical evidence" guarantee is scoped
--    to mutations through ProjectService, which a writer-census test bounds.
--
-- No preflight assertion for the triggers: they guard future UPDATEs only and
-- assert nothing about existing rows, so no historical data can violate them.
--
-- NO HASH FORMAT CHANGE, copied verbatim. ROW ORDER IS LOAD-BEARING.
-- FAIL CLOSED -- no IF NOT EXISTS / OR IGNORE on any clause below.

CREATE TABLE audit_log_v39 (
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
        'approval_capability_reissued',
        'recovery_operations_listed',
        'recovery_operation_inspected',
        -- Migration 028: Session/Run lifecycle events.
        'session_started',
        'session_completed',
        'run_started',
        'run_completed',
        -- Migration 032: explicit Project provisioning.
        'project_created',
        'project_grant_added',
        -- Migration 034: refused hierarchy linkage.
        'hierarchy_link_rejected',
        -- Migration 036: Action-relationship creation.
        'action_relationship_recorded',
        -- Migration 039: Project lifecycle mutations.
        'project_updated',
        'project_archived'
    ))
);

INSERT INTO audit_log_v39 (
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

DROP TABLE IF EXISTS temp._m039_rowcount_assert;

CREATE TEMP TABLE _m039_rowcount_assert (
    copied_all INTEGER NOT NULL CHECK (copied_all = 1)
);

INSERT INTO temp._m039_rowcount_assert (copied_all)
SELECT CASE
    WHEN (SELECT COUNT(*) FROM audit_log_v39) = (SELECT COUNT(*) FROM audit_log)
    THEN 1 ELSE 0
END;

DROP TABLE temp._m039_rowcount_assert;

DROP TABLE audit_log;

ALTER TABLE audit_log_v39 RENAME TO audit_log;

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

-- ---------------------------------------------------------------------------
-- Project identity is immutable. `projects` is FK-referenced by sessions, runs,
-- actions, decisions, executions and project_keys, so a rewritten project_id
-- would strand every one of them; created_at/created_by are the provenance an
-- audit reader relies on. schema_version is included because a row's shape
-- claim must not change under readers written against it.
-- ---------------------------------------------------------------------------

CREATE TRIGGER projects_identity_is_immutable
BEFORE UPDATE OF project_id, schema_version, created_at, created_by ON projects
WHEN NEW.project_id     IS NOT OLD.project_id
  OR NEW.schema_version IS NOT OLD.schema_version
  OR NEW.created_at     IS NOT OLD.created_at
  OR NEW.created_by     IS NOT OLD.created_by
BEGIN
    SELECT RAISE(ABORT, 'a project''s identity and provenance are immutable');
END;

-- ---------------------------------------------------------------------------
-- The Project lifecycle is one-way: active -> archived, and nothing out of
-- archived (docs/domain-model.md 15.1). Archiving is retention, not deletion,
-- so un-archiving would silently re-admit new Sessions to a Project whose
-- history was closed. Same-value updates remain a permitted no-op.
-- ---------------------------------------------------------------------------

CREATE TRIGGER projects_status_is_forward_only
BEFORE UPDATE OF status ON projects
WHEN OLD.status = 'archived' AND NEW.status IS NOT OLD.status
BEGIN
    SELECT RAISE(ABORT, 'an archived project cannot change status');
END;
