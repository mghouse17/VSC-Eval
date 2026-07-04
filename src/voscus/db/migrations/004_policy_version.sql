-- Migration 004: Add policy_version column to decisions table.
-- NOT idempotent in raw SQL (ALTER TABLE has no IF NOT EXISTS in SQLite).
-- Re-execution is prevented by the Python runner checking schema_migrations first.
ALTER TABLE decisions ADD COLUMN policy_version TEXT NOT NULL DEFAULT 'unknown';
-- Defensive update: ensures any row whose column evaluated to NULL gets the sentinel.
UPDATE decisions SET policy_version = 'unknown' WHERE policy_version IS NULL;
INSERT OR IGNORE INTO schema_migrations (version) VALUES ('004_policy_version');
