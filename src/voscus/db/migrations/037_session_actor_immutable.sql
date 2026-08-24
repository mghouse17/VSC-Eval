-- voscus:atomic
--
-- Migration 037: a Session's actor is immutable.
--
-- docs/phase2-scope.md §3 states that a Session has exactly one actor and that
-- the actor never changes. That was already true of every code path --
-- start_session writes actor_json once and complete_session touches only
-- status/ended_at/failure_*/summary -- but it was held up by convention alone.
-- Migration 033 gave sessions.project_id a trigger and left actor_json without
-- one, so direct SQL, a repair script, or a future generic update helper could
-- silently reassign a Session's provenance to a different agent. The actor is
-- identity, not mutable state, so it gets the same structural enforcement its
-- sibling invariants already have.
--
-- Modelled on sessions_project_is_immutable (033). Same-value updates stay a
-- permitted no-op, because the comparison is IS NOT rather than an unconditional
-- abort -- consistent with every other immutability trigger in this schema, and
-- IS NOT so a transition to or from NULL is covered too.
--
-- No preflight assertion: this guards future UPDATEs only and asserts nothing
-- about existing rows, so no historical data can violate it and there is
-- nothing to fail closed on.

CREATE TRIGGER sessions_actor_is_immutable
BEFORE UPDATE OF actor_json ON sessions
WHEN NEW.actor_json IS NOT OLD.actor_json
BEGIN
    SELECT RAISE(ABORT, 'a session''s actor is immutable');
END;
