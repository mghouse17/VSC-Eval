-- voscus:atomic
--
-- Migration 029: every new Execution is durably idempotent and attempt-linear.
--
-- Historical NULL keys remain readable. New inserts cannot opt out, each
-- Decision has at most one root Execution, and each retry parent has at most
-- one child. Existing duplicate attempt slots abort this migration atomically;
-- evidence is never silently deleted or rewritten.

DROP TABLE IF EXISTS temp._m029_attempt_assert;

CREATE TEMP TABLE _m029_attempt_assert (
    safe INTEGER NOT NULL CHECK (safe = 1)
);

INSERT INTO temp._m029_attempt_assert (safe)
SELECT CASE WHEN NOT EXISTS (
    SELECT 1
      FROM executions
     WHERE retry_of_execution_id IS NULL
     GROUP BY decision_id
    HAVING COUNT(*) > 1
) AND NOT EXISTS (
    SELECT 1
      FROM executions
     WHERE retry_of_execution_id IS NOT NULL
     GROUP BY retry_of_execution_id
    HAVING COUNT(*) > 1
) THEN 1 ELSE 0 END;

DROP TABLE temp._m029_attempt_assert;

CREATE UNIQUE INDEX idx_executions_one_root_per_decision
    ON executions (decision_id)
    WHERE retry_of_execution_id IS NULL;

CREATE UNIQUE INDEX idx_executions_one_child_per_retry
    ON executions (retry_of_execution_id)
    WHERE retry_of_execution_id IS NOT NULL;

CREATE TRIGGER executions_require_idempotency_key
BEFORE INSERT ON executions
WHEN NEW.idempotency_key IS NULL OR trim(NEW.idempotency_key) = ''
BEGIN
    SELECT RAISE(ABORT, 'executions.idempotency_key is required');
END;
