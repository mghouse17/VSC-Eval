-- Migration 007: Phase 1 canonical Approval envelope on `escalations`.
--
-- Approval (see docs/domain-model.md "Approval") maps 1:1 onto the existing
-- escalations table: Approval.approval_id IS escalations.escalation_id — no
-- new table, no rename. This migration only:
--   1. adds EXPIRED to the status CHECK vocabulary (Phase 0 had pending/
--      approved/rejected/cancelled only), and
--   2. adds nullable schema_version/project_id/reviewer/review_outcome/
--      reason/expires_at columns — a live-record projection of the same
--      human_review_json data already captured immutably in audit_log
--      (escalation_resolved / human_review_recorded events), matching the
--      "decisions vs audit_log — intentional overlap" precedent documented
--      in docs/database.md.
--
-- SQLite cannot ALTER a CHECK constraint, so — exactly like migration
-- 005_audit_hash_chain.sql did for audit_log — this recreates the table:
-- create escalations_v2, copy existing rows (new columns NULL/defaulted),
-- drop the old table, rename, and recreate its 4 indexes. escalations has no
-- triggers of its own (only audit_log does), so none need recreating here.
--
-- Existing rows are read-compatible: reviewer/review_outcome/reason for a
-- resolved Phase-0-era escalation are NOT backfilled here (backfilling would
-- require parsing every audit_log.human_review_json row and is out of scope
-- for a schema migration); voscus.db.domain_store.load_approval() falls back
-- to the audit_log human_review record when these columns are NULL — see
-- that module's docstring.
--
-- Idempotency: protected at the Python runner level via schema_migrations,
-- same as migration 005.

PRAGMA foreign_keys = OFF;

CREATE TABLE IF NOT EXISTS escalations_v2 (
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
    FOREIGN KEY (decision_id) REFERENCES decisions (decision_id),
    FOREIGN KEY (project_id) REFERENCES projects (project_id),
    CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'cancelled')),
    CHECK (urgency IN ('low', 'medium', 'high', 'critical')),
    CHECK (review_outcome IS NULL OR review_outcome IN ('approved', 'rejected'))
);

INSERT OR IGNORE INTO escalations_v2
    (escalation_id, decision_id, role, urgency, status, created_at, resolved_at)
    SELECT escalation_id, decision_id, role, urgency, status, created_at, resolved_at
    FROM escalations;

DROP TABLE escalations;
ALTER TABLE escalations_v2 RENAME TO escalations;

CREATE INDEX IF NOT EXISTS idx_escalations_decision_id ON escalations (decision_id);
CREATE INDEX IF NOT EXISTS idx_escalations_status      ON escalations (status);
CREATE INDEX IF NOT EXISTS idx_escalations_urgency     ON escalations (urgency);
CREATE INDEX IF NOT EXISTS idx_escalations_created_at  ON escalations (created_at);
CREATE INDEX IF NOT EXISTS idx_escalations_project_id  ON escalations (project_id);

PRAGMA foreign_keys = ON;

INSERT OR IGNORE INTO schema_migrations (version) VALUES ('007_approval_envelope');
