-- Migration 003: Rename REQUIRE_APPROVAL to ESCALATE in the decisions table.
-- Idempotent: UPDATE matches only rows still set to 'REQUIRE_APPROVAL'.
-- Re-running after all rows are 'ESCALATE' produces no change.
UPDATE decisions SET decision = 'ESCALATE' WHERE decision = 'REQUIRE_APPROVAL';
INSERT OR IGNORE INTO schema_migrations (version) VALUES ('003_escalate_rename');
