-- voscus:atomic
--
-- Migration 040: sequence_number, parent_run_id and retry_of_run_id stay
-- reserved and unpopulated on MANAGED Runs.
--
-- docs/phase2-scope.md §4 already declares these three columns "schema-reserved
-- and unpopulated", and no Phase 2 surface writes them: start_run passes none.
-- That was held up by convention alone. Migration 033 gave runs.project_id and
-- session_id triggers and 038 gave owner_agent_id/project_scope theirs, while
-- the reserved fields -- which a future phase will attach real meaning to --
-- had none, so direct SQL, a repair script, or a future generic writer could
-- populate them and silently create a Phase 2-era row carrying lineage the
-- contract says does not exist.
--
-- WHAT "MANAGED" MEANS HERE. A Run written through
-- SessionRunLifecycleService.start_run is the only kind Phase 2 creates, and it
-- is identifiable by owner_agent_id: insert_run never writes that column, so
-- ownership always arrives by a subsequent UPDATE. Migration 038 already uses
-- exactly this discriminator (runs_api_ownership_is_immutable_once_set), so the
-- triggers below inherit an established test rather than inventing one.
--
-- HISTORICAL ROWS ARE UNTOUCHED. Every WHEN clause keys on owner_agent_id, so a
-- Phase 1 ownerless Run keeps whatever parentage or sequence it carries and
-- stays readable through domain_store.load_run. Such a row is already outside
-- the agent HTTP surface -- _owned_run_row filters on owner_agent_id -- which is
-- the non-disclosure ownership contract, not something these triggers change.
--
-- REOPENING IS DELIBERATELY EASY. When a future phase gives these fields
-- meaning, its migration drops or replaces these triggers by name, exactly as
-- migration 033 drops and recreates migration 030's execution triggers. The
-- invariant is a statement about Phase 2, not a permanent prohibition.
--
-- FAIL CLOSED. The preflight refuses to migrate while any managed row already
-- violates the invariant, so a violation is reported rather than silently
-- frozen by trigger 3. It is expected to pass trivially: the only managed
-- writer passes none of these fields.

-- ---------------------------------------------------------------------------
-- Preflight: no managed Run may already carry a reserved value.
-- Follows the temp-table CHECK assertion pattern of migrations 023, 027 and 031;
-- the table is named for the failure so the raised IntegrityError identifies the
-- cause without a lookup.
-- ---------------------------------------------------------------------------

DROP TABLE IF EXISTS temp._m040_ABORT_managed_run_carries_reserved_fields;

CREATE TEMP TABLE _m040_ABORT_managed_run_carries_reserved_fields (
    every_managed_run_has_null_reserved_fields INTEGER NOT NULL
        CHECK (every_managed_run_has_null_reserved_fields = 1)
);

INSERT INTO temp._m040_ABORT_managed_run_carries_reserved_fields (
    every_managed_run_has_null_reserved_fields
)
SELECT CASE WHEN NOT EXISTS (
    SELECT 1 FROM runs
    WHERE owner_agent_id IS NOT NULL
      AND (parent_run_id IS NOT NULL
        OR retry_of_run_id IS NOT NULL
        OR sequence_number IS NOT NULL)
) THEN 1 ELSE 0 END;

DROP TABLE temp._m040_ABORT_managed_run_carries_reserved_fields;

-- ---------------------------------------------------------------------------
-- 1. A managed Run may not be INSERTed already carrying reserved values.
--    insert_run never writes owner_agent_id today, so this closes the path a
--    future writer would take if it set both in one statement -- which trigger 2
--    alone would not see.
-- ---------------------------------------------------------------------------

CREATE TRIGGER runs_reserved_fields_absent_on_managed_insert
BEFORE INSERT ON runs
WHEN NEW.owner_agent_id IS NOT NULL
 AND (NEW.parent_run_id IS NOT NULL
   OR NEW.retry_of_run_id IS NOT NULL
   OR NEW.sequence_number IS NOT NULL)
BEGIN
    SELECT RAISE(
        ABORT,
        'sequence_number, parent_run_id and retry_of_run_id are reserved and must be null on a managed run'
    );
END;

-- ---------------------------------------------------------------------------
-- 2. The managed path itself: ownership is assigned by UPDATE immediately after
--    insert_run, so a Run may not BECOME managed while carrying reserved values.
-- ---------------------------------------------------------------------------

CREATE TRIGGER runs_reserved_fields_absent_when_ownership_assigned
BEFORE UPDATE OF owner_agent_id ON runs
WHEN OLD.owner_agent_id IS NULL
 AND NEW.owner_agent_id IS NOT NULL
 AND (NEW.parent_run_id IS NOT NULL
   OR NEW.retry_of_run_id IS NOT NULL
   OR NEW.sequence_number IS NOT NULL)
BEGIN
    SELECT RAISE(
        ABORT,
        'a run may not become managed while carrying reserved lineage fields'
    );
END;

-- ---------------------------------------------------------------------------
-- 3. Once managed, the reserved fields may not be written at all. IS NOT so a
--    same-value update stays a permitted no-op, matching every other
--    immutability trigger in this schema.
-- ---------------------------------------------------------------------------

CREATE TRIGGER runs_reserved_fields_are_immutable_when_managed
BEFORE UPDATE OF parent_run_id, retry_of_run_id, sequence_number ON runs
WHEN OLD.owner_agent_id IS NOT NULL
 AND (NEW.parent_run_id   IS NOT OLD.parent_run_id
   OR NEW.retry_of_run_id IS NOT OLD.retry_of_run_id
   OR NEW.sequence_number IS NOT OLD.sequence_number)
BEGIN
    SELECT RAISE(
        ABORT,
        'a managed run''s reserved lineage fields are immutable'
    );
END;
