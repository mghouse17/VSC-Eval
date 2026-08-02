-- voscus:atomic:rebuild
-- Migration 022: durable ambiguous GitHub outcomes and safe reconciliation evidence.

CREATE TABLE github_gateway_requests_v2 (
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
    lease_owner         TEXT,
    lease_expires_at    TEXT,
    heartbeat_at        TEXT,
    fencing_token       INTEGER NOT NULL DEFAULT 0,
    external_correlation_id    TEXT,
    external_state_evidence_json TEXT,
    FOREIGN KEY (action_id)    REFERENCES actions (action_id),
    FOREIGN KEY (decision_id)  REFERENCES decisions (decision_id),
    FOREIGN KEY (approval_id)  REFERENCES escalations (escalation_id),
    FOREIGN KEY (execution_id) REFERENCES executions (execution_id),
    CHECK (status IN (
        'claimed', 'awaiting_approval', 'executing', 'unknown',
        'succeeded', 'failed', 'blocked'
    ))
);

INSERT INTO github_gateway_requests_v2 (
    idempotency_key, request_fingerprint, status, operation, repository,
    action_id, decision_id, approval_id, execution_id, safe_result_json,
    created_at, updated_at, lease_owner, lease_expires_at, heartbeat_at,
    fencing_token, external_correlation_id, external_state_evidence_json
)
SELECT
    idempotency_key, request_fingerprint, status, operation, repository,
    action_id, decision_id, approval_id, execution_id, safe_result_json,
    created_at, updated_at, lease_owner, lease_expires_at, heartbeat_at,
    fencing_token, NULL, NULL
FROM github_gateway_requests
ORDER BY rowid ASC;

DROP TABLE IF EXISTS temp._m022_rowcount_assert;
CREATE TEMP TABLE _m022_rowcount_assert (
    copied_all INTEGER NOT NULL CHECK (copied_all = 1)
);
INSERT INTO temp._m022_rowcount_assert (copied_all)
SELECT CASE
    WHEN (SELECT COUNT(*) FROM github_gateway_requests_v2) =
         (SELECT COUNT(*) FROM github_gateway_requests)
    THEN 1 ELSE 0
END;
DROP TABLE temp._m022_rowcount_assert;

DROP TABLE github_gateway_requests;
ALTER TABLE github_gateway_requests_v2 RENAME TO github_gateway_requests;

CREATE INDEX idx_github_gateway_requests_status
    ON github_gateway_requests (status);
CREATE INDEX idx_github_gateway_requests_lease
    ON github_gateway_requests (status, lease_expires_at);
