-- voscus:atomic:rebuild
-- Migration 024: tenant-scope GitHub gateway idempotency and recovery rows.
--
-- Historical rows are attributed from their durable action/execution linkage.
-- Rows created before governance linkage are isolated in a reserved legacy
-- principal bucket and cannot be reached through authenticated recovery APIs.

CREATE TABLE github_gateway_requests_v3 (
    principal_id       TEXT NOT NULL,
    project_id         TEXT NOT NULL,
    idempotency_key     TEXT NOT NULL,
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
    external_correlation_id      TEXT,
    external_state_evidence_json TEXT,
    PRIMARY KEY (principal_id, project_id, idempotency_key),
    FOREIGN KEY (action_id)    REFERENCES actions (action_id),
    FOREIGN KEY (decision_id)  REFERENCES decisions (decision_id),
    FOREIGN KEY (approval_id)  REFERENCES escalations (escalation_id),
    FOREIGN KEY (execution_id) REFERENCES executions (execution_id),
    CHECK (length(principal_id) > 0),
    CHECK (length(project_id) > 0),
    CHECK (status IN (
        'claimed', 'awaiting_approval', 'executing', 'unknown', 'abandoned',
        'succeeded', 'failed', 'blocked'
    ))
);

INSERT INTO github_gateway_requests_v3 (
    principal_id, project_id, idempotency_key, request_fingerprint, status,
    operation, repository, action_id, decision_id, approval_id, execution_id,
    safe_result_json, created_at, updated_at, lease_owner, lease_expires_at,
    heartbeat_at, fencing_token, external_correlation_id,
    external_state_evidence_json
)
SELECT
    COALESCE(a.agent_id, '__legacy__'),
    COALESCE(e.project_id, d.project_id, a.project_id, '__default__'),
    g.idempotency_key, g.request_fingerprint, g.status, g.operation,
    g.repository, g.action_id, g.decision_id, g.approval_id, g.execution_id,
    g.safe_result_json, g.created_at, g.updated_at, g.lease_owner,
    g.lease_expires_at, g.heartbeat_at, g.fencing_token,
    g.external_correlation_id, g.external_state_evidence_json
FROM github_gateway_requests AS g
LEFT JOIN actions AS a ON a.action_id = g.action_id
LEFT JOIN decisions AS d ON d.decision_id = g.decision_id
LEFT JOIN executions AS e ON e.execution_id = g.execution_id
ORDER BY g.rowid ASC;

DROP TABLE IF EXISTS temp._m024_rowcount_assert;
CREATE TEMP TABLE _m024_rowcount_assert (
    copied_all INTEGER NOT NULL CHECK (copied_all = 1)
);
INSERT INTO temp._m024_rowcount_assert (copied_all)
SELECT CASE
    WHEN (SELECT COUNT(*) FROM github_gateway_requests_v3) =
         (SELECT COUNT(*) FROM github_gateway_requests)
    THEN 1 ELSE 0
END;
DROP TABLE temp._m024_rowcount_assert;

DROP TABLE github_gateway_requests;
ALTER TABLE github_gateway_requests_v3 RENAME TO github_gateway_requests;

CREATE INDEX idx_github_gateway_requests_status
    ON github_gateway_requests (principal_id, project_id, status);
CREATE INDEX idx_github_gateway_requests_lease
    ON github_gateway_requests (principal_id, project_id, status, lease_expires_at);
