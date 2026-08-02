-- voscus:atomic
-- Migration 021: durable ownership and fencing for GitHub gateway work.
-- Existing active rows become ownerless and may be fenced by one replacement;
-- an `executing` row is never resumed automatically by the gateway.

ALTER TABLE github_gateway_requests ADD COLUMN lease_owner TEXT;
ALTER TABLE github_gateway_requests ADD COLUMN lease_expires_at TEXT;
ALTER TABLE github_gateway_requests ADD COLUMN heartbeat_at TEXT;
ALTER TABLE github_gateway_requests ADD COLUMN fencing_token INTEGER NOT NULL DEFAULT 0;

CREATE INDEX idx_github_gateway_requests_lease
    ON github_gateway_requests (status, lease_expires_at);
