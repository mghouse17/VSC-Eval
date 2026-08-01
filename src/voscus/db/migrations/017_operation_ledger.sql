-- voscus:atomic
--
-- Migration 017: the unified operation ledger.
--
-- One durable record per governed operation, keyed by the caller's idempotency
-- key. The atomic INSERT is the authority: whoever wins it owns the operation.
-- There is no find-then-create anywhere in this design.
--
-- WHAT THIS TABLE MAY HOLD (Boundary A)
-- ------------------------------------
-- Safe metadata and digests ONLY: a canonical request fingerprint, content
-- digests, sizes, target identifiers, linkage ids, and a safe outcome envelope.
-- Raw mutation content NEVER enters this table — not file bytes, not shell
-- environments, not GitHub file content, not workflow inputs. Restart
-- resumability must not defeat the "secrets never persist" guarantee, so the
-- ledger stores enough to resume an operation's LIFECYCLE and replay its
-- OUTCOME, and deliberately not enough to re-execute it without the caller
-- resupplying the content (which is then matched against request_digest).
--
-- KEY SHAPE
-- ---------
-- (principal_id, project_id, operation, idempotency_key), all four NOT NULL.
-- A nullable column in a SQLite uniqueness constraint permits multiple rows
-- with otherwise identical keys, which would silently defeat deduplication, so
-- callers with no project are normalized to the reserved '__default__' scope
-- before they reach this table.
--
-- This table is new and empty; github_gateway_requests is untouched here and is
-- migrated forward separately once the gateway stops orchestrating.

CREATE TABLE operation_ledger (
    -- Composite identity ------------------------------------------------
    principal_id          TEXT NOT NULL,
    project_id            TEXT NOT NULL,
    operation             TEXT NOT NULL,
    idempotency_key       TEXT NOT NULL,

    -- Request identity (safe: a digest, never the content) ---------------
    request_fingerprint   TEXT NOT NULL,
    request_digest        TEXT,
    actor_id              TEXT NOT NULL,
    resource              TEXT,

    -- Processing state, kept separate from the policy outcome so that a
    -- successfully returned BLOCK is a successfully completed request.
    status                TEXT NOT NULL,
    policy_outcome        TEXT,
    approval_outcome      TEXT,

    -- Governance linkage --------------------------------------------------
    action_id             TEXT,
    decision_id           TEXT,
    approval_id           TEXT,
    execution_id          TEXT,

    -- Ownership: leases and fencing ---------------------------------------
    -- Lease expiry means the owner is GONE, never that the operation failed.
    -- The fencing token increments on every ownership change so a stale owner's
    -- write is rejected by CAS even if it wakes up mid-dispatch.
    lease_owner           TEXT,
    lease_expires_at      TEXT,
    heartbeat_at          TEXT,
    fencing_token         INTEGER NOT NULL DEFAULT 1,
    attempt_count         INTEGER NOT NULL DEFAULT 1,
    abandon_deadline      TEXT,
    reconciled_at         TEXT,

    -- Remote truth ---------------------------------------------------------
    -- A request id does not establish whether a mutation landed. Operation
    -- specific desired-state evidence (PR number + head SHA, ref SHA, path +
    -- blob SHA, release tag, workflow correlation) is what reconciliation can
    -- actually re-query.
    external_correlation_id     TEXT,
    external_state_evidence_json TEXT,

    -- Replayable outcome envelope (safe fields only; see operation_ledger.py
    -- for the enforced allowlist). Exception MESSAGES are never stored — only
    -- the class name and a typed code.
    outcome_envelope_json TEXT,

    created_at            TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at            TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (principal_id, project_id, operation, idempotency_key),

    FOREIGN KEY (action_id)    REFERENCES actions (action_id),
    FOREIGN KEY (decision_id)  REFERENCES decisions (decision_id),
    FOREIGN KEY (approval_id)  REFERENCES escalations (escalation_id),
    FOREIGN KEY (execution_id) REFERENCES executions (execution_id),

    CHECK (length(principal_id) > 0),
    CHECK (length(project_id) > 0),
    CHECK (length(operation) > 0),
    CHECK (length(idempotency_key) > 0),
    CHECK (fencing_token >= 1),
    CHECK (attempt_count >= 1),
    CHECK (status IN (
        -- active
        'claimed',
        'evaluated',
        'awaiting_approval',
        'approved',
        'approved_awaiting_resume',
        'execution_claimed',
        'executing',
        -- terminal
        'responded',        -- completed with NO dispatch (decision-only, BLOCK, denial)
        'request_failed',   -- DETERMINISTIC pre-dispatch failure only
        'succeeded',
        'failed',
        'unknown',          -- dispatch ambiguous; blocks re-claim until reconciled
        'abandoned'         -- ownerless pre-claim, known NOT dispatched; re-claimable
    )),
    CHECK (policy_outcome IS NULL
           OR policy_outcome IN ('ALLOW', 'WARN', 'ESCALATE', 'BLOCK')),
    CHECK (approval_outcome IS NULL
           OR approval_outcome IN ('approved', 'rejected', 'cancelled', 'expired'))
);

CREATE INDEX idx_operation_ledger_status ON operation_ledger (status);

-- Reconciliation sweeps for ownerless active rows by lease expiry, which is the
-- only signal that survives a crash that died before it could write a status.
CREATE INDEX idx_operation_ledger_lease
    ON operation_ledger (status, lease_expires_at);

CREATE INDEX idx_operation_ledger_execution ON operation_ledger (execution_id);
CREATE INDEX idx_operation_ledger_action ON operation_ledger (action_id);

CREATE TRIGGER operation_ledger_touch_updated_at
AFTER UPDATE ON operation_ledger
FOR EACH ROW
BEGIN
    UPDATE operation_ledger
       SET updated_at = CURRENT_TIMESTAMP
     WHERE principal_id   = NEW.principal_id
       AND project_id     = NEW.project_id
       AND operation      = NEW.operation
       AND idempotency_key = NEW.idempotency_key
       AND updated_at     = OLD.updated_at;
END;
