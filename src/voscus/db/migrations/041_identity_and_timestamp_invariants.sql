-- voscus:atomic
--
-- Migration 041: identity, creation time, and start time become structurally
-- immutable; terminal timestamps are settable exactly once and must agree with
-- terminal status.
--
-- WHY NOW. Chunk B's exit gate is that Session/Run semantics are stable enough
-- to build durable read models on. A read model that sorts, windows or paginates
-- by identity and time is only as trustworthy as the guarantee that those values
-- do not move. Today exactly one of them is guaranteed: migration 039 made
-- projects.project_id/created_at immutable. Every other entity's primary key can
-- be rewritten by a plain UPDATE, and no start or completion timestamp is
-- protected at all -- so a repair script, a future generic writer, or a mistaken
-- backfill could silently renumber history or slide a Run's start.
--
-- WHAT THIS IS NOT. No column is added, no table is rebuilt, no stored value is
-- rewritten. This migration installs triggers only, following the additive
-- pattern of 037 (session actor), 038 (ownership) and 040 (reserved fields).
-- Historical rows keep their bytes; the invariants bind writes from here on.
--
-- SAFE AGAINST EVERY SHIPPED WRITER. Verified before writing this migration:
--   * no production code rewrites a primary key. The only "SET project_id,
--     session_id, run_id" site is domain_store._link_hierarchy, which writes
--     FOREIGN KEY columns on actions/decisions -- already governed by migration
--     033 -- never a table's own identifier. That is why every trigger below
--     names only the row's own id;
--   * no production code rewrites created_at, started_at, ended_at or
--     completed_at. The lifecycle service sets a terminal timestamp exactly once,
--     from NULL, in the same statement that sets the terminal status.
--
-- COMPARISONS USE datetime(), NOT STRING ORDER. Stored timestamps are not all
-- one shape: managed writers emit ISO-8601 with +00:00, while rows created by a
-- SQLite DEFAULT CURRENT_TIMESTAMP carry 'YYYY-MM-DD HH:MM:SS'. Comparing those
-- as text is wrong, and wrong in the dangerous direction: ' ' (0x20) sorts
-- before 'T' (0x54), so a space-form 14:00 compares as EARLIER than an ISO
-- 13:00 and a genuine backwards-ordering violation is missed. datetime()
-- normalizes both shapes first, so the check means what it says.
--
-- REOPENING IS BY NAME. If a later phase needs to relax one of these -- for
-- instance an explicit, audited reconciliation that backfills a legacy Run's
-- absent start -- its migration drops and recreates the trigger by name, exactly
-- as migration 033 drops migration 030's execution triggers. These are
-- statements about Phase 2, not permanent prohibitions.

-- ---------------------------------------------------------------------------
-- Preflights. Fail closed: refuse to install an invariant that existing data
-- already violates, so the violation is reported rather than silently frozen.
-- Temp-table CHECK pattern of migrations 023, 027, 031 and 040; each table is
-- named for its failure so the raised IntegrityError identifies the cause.
-- ---------------------------------------------------------------------------

DROP TABLE IF EXISTS temp._m041_ABORT_terminal_status_without_timestamp;

CREATE TEMP TABLE _m041_ABORT_terminal_status_without_timestamp (
    every_row_agrees INTEGER NOT NULL CHECK (every_row_agrees = 1)
);

INSERT INTO temp._m041_ABORT_terminal_status_without_timestamp (every_row_agrees)
SELECT CASE WHEN NOT EXISTS (
    SELECT 1 FROM sessions
    WHERE (status IN ('completed', 'failed', 'cancelled', 'expired'))
       <> (ended_at IS NOT NULL)
    UNION ALL
    SELECT 1 FROM runs
    WHERE (status IN ('succeeded', 'failed', 'cancelled', 'timed_out'))
       <> (completed_at IS NOT NULL)
) THEN 1 ELSE 0 END;

DROP TABLE temp._m041_ABORT_terminal_status_without_timestamp;

DROP TABLE IF EXISTS temp._m041_ABORT_terminal_timestamp_precedes_start;

CREATE TEMP TABLE _m041_ABORT_terminal_timestamp_precedes_start (
    every_row_is_ordered INTEGER NOT NULL CHECK (every_row_is_ordered = 1)
);

-- The same two arms as the triggers: out of order, OR unreadable. A row whose
-- timestamp SQLite cannot parse would slip past a bare `<` comparison (NULL is
-- not true), and the migration would then install a guard over data that
-- already violates it.
INSERT INTO temp._m041_ABORT_terminal_timestamp_precedes_start (every_row_is_ordered)
SELECT CASE WHEN NOT EXISTS (
    SELECT 1 FROM sessions
    WHERE ended_at IS NOT NULL AND started_at IS NOT NULL
      AND (datetime(ended_at)   IS NULL
        OR datetime(started_at) IS NULL
        OR datetime(ended_at)    < datetime(started_at))
    UNION ALL
    SELECT 1 FROM runs
    WHERE completed_at IS NOT NULL AND started_at IS NOT NULL
      AND (datetime(completed_at) IS NULL
        OR datetime(started_at)   IS NULL
        OR datetime(completed_at)  < datetime(started_at))
) THEN 1 ELSE 0 END;

DROP TABLE temp._m041_ABORT_terminal_timestamp_precedes_start;

-- ---------------------------------------------------------------------------
-- 1. Identity and creation time are immutable, for the six entities that had no
--    such guarantee. projects already has one (039) and action_relationships is
--    wholly immutable (prevent_action_relationships_update, 035), so together
--    all eight entities in the identity contract are now covered.
-- ---------------------------------------------------------------------------

CREATE TRIGGER sessions_identity_is_immutable
BEFORE UPDATE OF session_id, created_at ON sessions
WHEN NEW.session_id IS NOT OLD.session_id
  OR NEW.created_at IS NOT OLD.created_at
BEGIN
    SELECT RAISE(ABORT, 'a session identifier and creation time are immutable');
END;

CREATE TRIGGER runs_identity_is_immutable
BEFORE UPDATE OF run_id, created_at ON runs
WHEN NEW.run_id     IS NOT OLD.run_id
  OR NEW.created_at IS NOT OLD.created_at
BEGIN
    SELECT RAISE(ABORT, 'a run identifier and creation time are immutable');
END;

CREATE TRIGGER actions_identity_is_immutable
BEFORE UPDATE OF action_id, created_at ON actions
WHEN NEW.action_id  IS NOT OLD.action_id
  OR NEW.created_at IS NOT OLD.created_at
BEGIN
    SELECT RAISE(ABORT, 'an action identifier and creation time are immutable');
END;

CREATE TRIGGER decisions_identity_is_immutable
BEFORE UPDATE OF decision_id, created_at ON decisions
WHEN NEW.decision_id IS NOT OLD.decision_id
  OR NEW.created_at  IS NOT OLD.created_at
BEGIN
    SELECT RAISE(ABORT, 'a decision identifier and creation time are immutable');
END;

-- An approval's identifier and creation time are immutable, exactly like every
-- other entity here. An earlier draft exempted created_at on the grounds that it
-- is validated as a pair with expires_at (expires_at >= requested_at) and that
-- freezing one would make a past-due approval unrepresentable. That reasoning
-- was wrong: an approval becomes past due because time passes, and its deadline
-- can still be moved -- expires_at is a separate, still-writable column. The
-- only thing the exemption bought was a convenient test fixture, which is not a
-- reason to leave a creation time rewritable in production.
CREATE TRIGGER escalations_identity_is_immutable
BEFORE UPDATE OF escalation_id, created_at ON escalations
WHEN NEW.escalation_id IS NOT OLD.escalation_id
  OR NEW.created_at    IS NOT OLD.created_at
BEGIN
    SELECT RAISE(ABORT, 'an approval identifier and creation time are immutable');
END;

-- The pairing itself, enforced here rather than only in the Approval model, and
-- on both statement kinds. Same fail-closed shape as the other ordering guards:
-- a deadline SQLite cannot read as a time is refused rather than admitted by a
-- NULL comparison.
CREATE TRIGGER escalations_expires_at_not_before_created_at_insert
BEFORE INSERT ON escalations
WHEN NEW.expires_at IS NOT NULL
 AND NEW.created_at IS NOT NULL
 AND (datetime(NEW.expires_at) IS NULL
   OR datetime(NEW.created_at) IS NULL
   OR datetime(NEW.expires_at)  < datetime(NEW.created_at))
BEGIN
    SELECT RAISE(ABORT, 'an approval expires_at must be a readable time at or after its created_at');
END;

CREATE TRIGGER escalations_expires_at_not_before_created_at_update
BEFORE UPDATE OF expires_at, created_at ON escalations
WHEN NEW.expires_at IS NOT NULL
 AND NEW.created_at IS NOT NULL
 AND (datetime(NEW.expires_at) IS NULL
   OR datetime(NEW.created_at) IS NULL
   OR datetime(NEW.expires_at)  < datetime(NEW.created_at))
BEGIN
    SELECT RAISE(ABORT, 'an approval expires_at must be a readable time at or after its created_at');
END;

CREATE TRIGGER escalations_resolved_at_is_write_once
BEFORE UPDATE OF resolved_at ON escalations
WHEN OLD.resolved_at IS NOT NULL
 AND NEW.resolved_at IS NOT OLD.resolved_at
BEGIN
    SELECT RAISE(ABORT, 'an approval resolved_at is written once and never rewritten');
END;

CREATE TRIGGER executions_identity_is_immutable
BEFORE UPDATE OF execution_id, created_at ON executions
WHEN NEW.execution_id IS NOT OLD.execution_id
  OR NEW.created_at   IS NOT OLD.created_at
BEGIN
    SELECT RAISE(ABORT, 'an execution identifier and creation time are immutable');
END;

-- ---------------------------------------------------------------------------
-- 2. started_at never moves -- forward, backward, or away.
--
--    sessions.started_at is NOT NULL, so this is simply immutability.
--    runs.started_at is nullable because a reserved PENDING Run has never
--    started; IS NOT covers that case too, so NULL -> value is refused along
--    with value -> other and value -> NULL. A legacy PENDING Run's absent start
--    is therefore permanent, which is consistent with PENDING having no outgoing
--    edges (docs/phase2-scope.md): a Run that cannot leave PENDING cannot
--    acquire a start. Backfilling one is the reopening case described above.
-- ---------------------------------------------------------------------------

CREATE TRIGGER sessions_started_at_is_immutable
BEFORE UPDATE OF started_at ON sessions
WHEN NEW.started_at IS NOT OLD.started_at
BEGIN
    SELECT RAISE(ABORT, 'a session started_at is immutable');
END;

CREATE TRIGGER runs_started_at_is_immutable
BEFORE UPDATE OF started_at ON runs
WHEN NEW.started_at IS NOT OLD.started_at
BEGIN
    SELECT RAISE(ABORT, 'a run started_at is immutable once recorded');
END;

-- ---------------------------------------------------------------------------
-- 3. A terminal timestamp is written exactly once. NULL -> value is the
--    completion the lifecycle service performs; value -> anything else is a
--    rewrite of settled history. Same "settable once" shape as migration 038's
--    runs_api_ownership_is_immutable_once_set.
-- ---------------------------------------------------------------------------

CREATE TRIGGER sessions_ended_at_is_write_once
BEFORE UPDATE OF ended_at ON sessions
WHEN OLD.ended_at IS NOT NULL
 AND NEW.ended_at IS NOT OLD.ended_at
BEGIN
    SELECT RAISE(ABORT, 'a session ended_at is written once and never rewritten');
END;

CREATE TRIGGER runs_completed_at_is_write_once
BEFORE UPDATE OF completed_at ON runs
WHEN OLD.completed_at IS NOT NULL
 AND NEW.completed_at IS NOT OLD.completed_at
BEGIN
    SELECT RAISE(ABORT, 'a run completed_at is written once and never rewritten');
END;

-- ---------------------------------------------------------------------------
-- 4. Terminal status and terminal timestamp agree, in both directions, on both
--    INSERT and UPDATE. One without the other is a row a read model cannot
--    interpret: a "completed" Session with no end has no position on a timeline,
--    and an "active" Session carrying an end contradicts itself.
-- ---------------------------------------------------------------------------

CREATE TRIGGER sessions_terminal_status_requires_ended_at_insert
BEFORE INSERT ON sessions
WHEN (NEW.status IN ('completed', 'failed', 'cancelled', 'expired'))
  <> (NEW.ended_at IS NOT NULL)
BEGIN
    SELECT RAISE(ABORT, 'a session terminal status and ended_at must agree');
END;

CREATE TRIGGER sessions_terminal_status_requires_ended_at_update
BEFORE UPDATE OF status, ended_at ON sessions
WHEN (NEW.status IN ('completed', 'failed', 'cancelled', 'expired'))
  <> (NEW.ended_at IS NOT NULL)
BEGIN
    SELECT RAISE(ABORT, 'a session terminal status and ended_at must agree');
END;

CREATE TRIGGER runs_terminal_status_requires_completed_at_insert
BEFORE INSERT ON runs
WHEN (NEW.status IN ('succeeded', 'failed', 'cancelled', 'timed_out'))
  <> (NEW.completed_at IS NOT NULL)
BEGIN
    SELECT RAISE(ABORT, 'a run terminal status and completed_at must agree');
END;

CREATE TRIGGER runs_terminal_status_requires_completed_at_update
BEFORE UPDATE OF status, completed_at ON runs
WHEN (NEW.status IN ('succeeded', 'failed', 'cancelled', 'timed_out'))
  <> (NEW.completed_at IS NOT NULL)
BEGIN
    SELECT RAISE(ABORT, 'a run terminal status and completed_at must agree');
END;

-- ---------------------------------------------------------------------------
-- 5. A terminal timestamp never precedes the start -- on INSERT as well as
--    UPDATE, and refusing values SQLite cannot read as a time.
--
--    BOTH statement kinds. Guarding only UPDATE leaves the front door open: a
--    single INSERT can land a row whose completion precedes its start, and the
--    status/timestamp equivalence above happily passes it because both columns
--    are present. Ordering has to be checked wherever the pair is written.
--
--    AND FAIL CLOSED ON GARBAGE. datetime('not-a-time') is NULL, and
--    `NULL < x` is NULL, which SQLite treats as false -- so a bare comparison
--    silently ADMITS an unparseable timestamp rather than refusing it. The
--    explicit `IS NULL` arms are what make an unreadable value a violation
--    instead of a free pass. A string SQLite cannot interpret as a time is not
--    a timestamp, and storing it is how a read model later reports nonsense.
-- ---------------------------------------------------------------------------

CREATE TRIGGER sessions_ended_at_not_before_started_at_insert
BEFORE INSERT ON sessions
WHEN NEW.ended_at   IS NOT NULL
 AND NEW.started_at IS NOT NULL
 AND (datetime(NEW.ended_at)   IS NULL
   OR datetime(NEW.started_at) IS NULL
   OR datetime(NEW.ended_at)    < datetime(NEW.started_at))
BEGIN
    SELECT RAISE(ABORT, 'a session ended_at must be a readable time at or after its started_at');
END;

CREATE TRIGGER sessions_ended_at_not_before_started_at
BEFORE UPDATE OF status, ended_at, started_at ON sessions
WHEN NEW.ended_at   IS NOT NULL
 AND NEW.started_at IS NOT NULL
 AND (datetime(NEW.ended_at)   IS NULL
   OR datetime(NEW.started_at) IS NULL
   OR datetime(NEW.ended_at)    < datetime(NEW.started_at))
BEGIN
    SELECT RAISE(ABORT, 'a session ended_at must be a readable time at or after its started_at');
END;

CREATE TRIGGER runs_completed_at_not_before_started_at_insert
BEFORE INSERT ON runs
WHEN NEW.completed_at IS NOT NULL
 AND NEW.started_at   IS NOT NULL
 AND (datetime(NEW.completed_at) IS NULL
   OR datetime(NEW.started_at)   IS NULL
   OR datetime(NEW.completed_at)  < datetime(NEW.started_at))
BEGIN
    SELECT RAISE(ABORT, 'a run completed_at must be a readable time at or after its started_at');
END;

CREATE TRIGGER runs_completed_at_not_before_started_at
BEFORE UPDATE OF status, completed_at, started_at ON runs
WHEN NEW.completed_at IS NOT NULL
 AND NEW.started_at   IS NOT NULL
 AND (datetime(NEW.completed_at) IS NULL
   OR datetime(NEW.started_at)   IS NULL
   OR datetime(NEW.completed_at)  < datetime(NEW.started_at))
BEGIN
    SELECT RAISE(ABORT, 'a run completed_at must be a readable time at or after its started_at');
END;
