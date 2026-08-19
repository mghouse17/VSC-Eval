-- voscus:atomic
--
-- Migration 030: an approval is a single-use execution authorization.
--
-- Migration 018 gave approvals the columns needed to be spent exactly once, and
-- the service layer consumed them atomically with the execution claim — but only
-- on the guarded paths. The raw Execution HTTP API called the state machine
-- directly, and the state machine has no notion of authorization_consumed_at.
-- One APPROVED ESCALATE approval could therefore drive any number of distinct
-- Executions to EXECUTING with its consumption columns still NULL.
--
-- The service now routes every path through one primitive. This migration is the
-- defense underneath it: even a direct UPDATE cannot authorize an ESCALATE
-- Execution unless its approval names that very Execution and is consumed.
--
-- ESCALATE IS DERIVED FROM THE DECISION, never from the presence of an
-- approval_id. Keying on the column would be a proxy, not the invariant: an
-- UPDATE that sets approval_id to NULL would satisfy it while authorizing an
-- ESCALATE Execution with no approval at all. decisions.decision holds the
-- FinalDecision value and migration 003 already rewrote the legacy
-- 'REQUIRE_APPROVAL' spelling, so 'ESCALATE' mirrors the Python
-- _OUTCOME_TO_DISPOSITION mapping exactly (see domain_model/relationships.py).
--
-- THE GUARD COVERS 'authorized' AND 'executing'. Guarding only the exact
-- PENDING -> AUTHORIZED edge would leave a direct PENDING -> EXECUTING update,
-- or an INSERT with status = 'executing', walking straight past it.
--
-- IT FIRES ONLY WHEN THE STATUS CHANGES. A row already in an authority-bearing
-- state is rewritten constantly by lease claims, heartbeats and reconciliation
-- timestamps, none of which change status; aborting those would break every
-- worker. Entry into the state is the moment authority is granted, and that is
-- what is checked.
--
-- LEGACY DATA. Terminal Executions are history: they cannot act again, so they
-- are retained exactly as they are and no trigger touches them. LIVE ones can
-- still lease, start and dispatch, so an 'authorized' or 'executing' ESCALATE
-- Execution whose approval does not bind back to it aborts this migration
-- atomically — the runner rolls back and records no schema version.
--
-- MIGRATION PRECONDITION: resolve or cancel any live ESCALATE Execution that was
-- authorized through the pre-030 HTTP bypass before upgrading. Its authority was
-- never recorded as spent, so there is no honest way to reconstruct which
-- approval it consumed; deciding that is an operator's call, not a migration's.

DROP TABLE IF EXISTS temp._m030_authorization_assert;

CREATE TEMP TABLE _m030_authorization_assert (
    safe INTEGER NOT NULL CHECK (safe = 1)
);

INSERT INTO temp._m030_authorization_assert (safe)
SELECT CASE WHEN NOT EXISTS (
    SELECT 1
      FROM executions x
      JOIN decisions xd ON xd.decision_id = x.decision_id
     WHERE x.status IN ('authorized', 'executing')
       AND xd.decision = 'ESCALATE'
       AND NOT EXISTS (
           SELECT 1
             FROM escalations e
             JOIN decisions d ON d.decision_id = e.decision_id
            WHERE e.escalation_id              = x.approval_id
              AND e.decision_id                = x.decision_id
              AND d.action_id                  = x.action_id
              AND e.authorization_execution_id = x.execution_id
              AND e.authorization_consumed_at IS NOT NULL
       )
) THEN 1 ELSE 0 END;

DROP TABLE temp._m030_authorization_assert;

CREATE TRIGGER executions_escalate_authorization_requires_consumed_approval_insert
BEFORE INSERT ON executions
WHEN NEW.status IN ('authorized', 'executing')
 AND EXISTS (
     SELECT 1 FROM decisions d
      WHERE d.decision_id = NEW.decision_id AND d.decision = 'ESCALATE'
 )
 AND NOT EXISTS (
     SELECT 1
       FROM escalations e
       JOIN decisions d ON d.decision_id = e.decision_id
      WHERE e.escalation_id              = NEW.approval_id
        AND e.decision_id                = NEW.decision_id
        AND d.action_id                  = NEW.action_id
        AND e.authorization_execution_id = NEW.execution_id
        AND e.authorization_consumed_at IS NOT NULL
 )
BEGIN
    SELECT RAISE(ABORT, 'an ESCALATE execution requires a consumed approval bound to it');
END;

CREATE TRIGGER executions_escalate_authorization_requires_consumed_approval_update
BEFORE UPDATE ON executions
WHEN NEW.status IN ('authorized', 'executing')
 AND NEW.status <> OLD.status
 AND EXISTS (
     SELECT 1 FROM decisions d
      WHERE d.decision_id = NEW.decision_id AND d.decision = 'ESCALATE'
 )
 AND NOT EXISTS (
     SELECT 1
       FROM escalations e
       JOIN decisions d ON d.decision_id = e.decision_id
      WHERE e.escalation_id              = NEW.approval_id
        AND e.decision_id                = NEW.decision_id
        AND d.action_id                  = NEW.action_id
        AND e.authorization_execution_id = NEW.execution_id
        AND e.authorization_consumed_at IS NOT NULL
 )
BEGIN
    SELECT RAISE(ABORT, 'an ESCALATE execution requires a consumed approval bound to it');
END;

-- An Execution's governance linkage is fixed once it leaves PENDING. Without
-- this, an already-authorized Execution could be re-pointed at a different
-- Action, Decision or approval after the fact, which would make the trigger
-- above check a binding that no longer describes the work that ran. Terminal
-- legacy rows are untouched; only future rewrites of them are blocked.
CREATE TRIGGER executions_binding_is_immutable_after_pending
BEFORE UPDATE ON executions
WHEN OLD.status <> 'pending'
 AND (NEW.action_id   IS NOT OLD.action_id
   OR NEW.decision_id IS NOT OLD.decision_id
   OR NEW.approval_id IS NOT OLD.approval_id)
BEGIN
    SELECT RAISE(ABORT, 'an execution''s action, decision and approval are immutable after pending');
END;

-- A consumed authorization is frozen OUTRIGHT, not merely pinned to its
-- execution. Freezing only authorization_execution_id would leave the obvious
-- bypass of clearing authorization_consumed_at first and then re-pointing the
-- approval at a second Execution. Every column is compared with IS NOT so a
-- transition to or from NULL is covered too.
--
-- Nothing legitimate writes a consumed row: resolve_approval and
-- expire_escalation_if_due both require status = 'pending' (a consumed approval
-- is 'approved'), supersede_approval skips consumed rows explicitly, and
-- consumption itself only ever fires on an unconsumed row.
CREATE TRIGGER escalations_consumed_authorization_is_immutable
BEFORE UPDATE ON escalations
WHEN OLD.authorization_consumed_at IS NOT NULL
 AND (NEW.escalation_id                  IS NOT OLD.escalation_id
   OR NEW.schema_version                 IS NOT OLD.schema_version
   OR NEW.decision_id                    IS NOT OLD.decision_id
   OR NEW.project_id                     IS NOT OLD.project_id
   OR NEW.role                           IS NOT OLD.role
   OR NEW.urgency                        IS NOT OLD.urgency
   OR NEW.status                         IS NOT OLD.status
   OR NEW.reviewer                       IS NOT OLD.reviewer
   OR NEW.review_outcome                 IS NOT OLD.review_outcome
   OR NEW.reason                         IS NOT OLD.reason
   OR NEW.expires_at                     IS NOT OLD.expires_at
   OR NEW.created_at                     IS NOT OLD.created_at
   OR NEW.resolved_at                    IS NOT OLD.resolved_at
   OR NEW.identity_source                IS NOT OLD.identity_source
   OR NEW.conditions_json                IS NOT OLD.conditions_json
   OR NEW.policy_version                 IS NOT OLD.policy_version
   OR NEW.authorization_consumed_at      IS NOT OLD.authorization_consumed_at
   OR NEW.authorization_capability_id    IS NOT OLD.authorization_capability_id
   OR NEW.authorization_execution_id     IS NOT OLD.authorization_execution_id
   OR NEW.authorization_superseded_at    IS NOT OLD.authorization_superseded_at
   OR NEW.authorization_superseded_reason IS NOT OLD.authorization_superseded_reason)
BEGIN
    SELECT RAISE(ABORT, 'a consumed approval authorization is immutable');
END;
