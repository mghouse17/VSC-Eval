-- Enforce audit_log immutability at the database level.
-- BEFORE UPDATE and BEFORE DELETE triggers prevent any mutation of audit rows.
-- Violations raise sqlite3.IntegrityError in Python's sqlite3 module.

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

INSERT OR IGNORE INTO schema_migrations (version) VALUES ('002_audit_triggers');
