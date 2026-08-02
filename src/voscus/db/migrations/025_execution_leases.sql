-- voscus:atomic
-- Migration 025: durable ownership, deadlines, heartbeats, and fencing for
-- general execution workers. Existing rows remain ownerless and are never
-- implicitly redispatched.

ALTER TABLE executions ADD COLUMN lease_owner TEXT;
ALTER TABLE executions ADD COLUMN lease_expires_at TEXT;
ALTER TABLE executions ADD COLUMN heartbeat_at TEXT;
ALTER TABLE executions ADD COLUMN fencing_token INTEGER NOT NULL DEFAULT 0;
ALTER TABLE executions ADD COLUMN execution_deadline_at TEXT;

CREATE INDEX idx_executions_lease
    ON executions (status, lease_expires_at);
CREATE INDEX idx_executions_deadline
    ON executions (status, execution_deadline_at);
