-- Migration 014: GitHub gateway idempotency ledger.
--
-- Purely additive: one new table, touches nothing else. The gateway claims a row
-- ATOMICALLY at the very start of a mutating request (idempotency_key is the
-- PRIMARY KEY, so a duplicate INSERT fails with an integrity error the coordinator
-- catches). This makes the database uniqueness constraint the authoritative
-- idempotency control (no find-then-create race) and lets an approved escalation be
-- replayed by reference (the row carries decision_id/approval_id/execution_id), so
-- a retry can never mint a second approval or a duplicate GitHub mutation.
--
-- The ledger stores only SAFE metadata + the normalized safe result JSON. It never
-- stores tokens, headers, raw repository content, or secret workflow inputs.
--
-- Idempotency: protected at the Python runner level via schema_migrations.

CREATE TABLE IF NOT EXISTS github_gateway_requests (
    idempotency_key     TEXT NOT NULL PRIMARY KEY,
    request_fingerprint TEXT NOT NULL,
    status              TEXT NOT NULL,
    operation           TEXT NOT NULL,
    repository          TEXT NOT NULL,
    action_id           TEXT,
    decision_id         TEXT,
    approval_id         TEXT,
    execution_id        TEXT,
    safe_result_json    TEXT,
    created_at          TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (action_id)    REFERENCES actions (action_id),
    FOREIGN KEY (decision_id)  REFERENCES decisions (decision_id),
    FOREIGN KEY (approval_id)  REFERENCES escalations (escalation_id),
    FOREIGN KEY (execution_id) REFERENCES executions (execution_id),
    CHECK (status IN (
        'claimed', 'awaiting_approval', 'executing',
        'succeeded', 'failed', 'blocked'
    ))
);

CREATE INDEX IF NOT EXISTS idx_github_gateway_requests_status
    ON github_gateway_requests (status);

INSERT OR IGNORE INTO schema_migrations (version) VALUES ('014_github_gateway_requests');
