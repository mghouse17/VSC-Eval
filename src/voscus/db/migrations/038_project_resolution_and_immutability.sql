-- voscus:atomic
--
-- Migration 038: close the remaining Project-resolution and parentage gaps.
--
-- resolved_project_grants is the canonical relational projection of
-- (agent_id, project_key) -> project_id. A grant row alone is not authority:
-- the key must also be bound to the same durable Project in project_keys.

CREATE VIEW resolved_project_grants AS
SELECT g.agent_id, k.project_key, k.project_id
FROM project_keys AS k
JOIN api_project_scopes AS g
  ON g.project_scope = k.project_key
 AND g.project_id = k.project_id;

-- A Decision's parent Action is part of its immutable hierarchy. The 033
-- trigger protected only the denormalized Project/Session/Run triple, which
-- allowed a Decision to move to another Action in the same Run.
CREATE TRIGGER decisions_action_is_immutable
BEFORE UPDATE OF action_id ON decisions
WHEN NEW.action_id IS NOT OLD.action_id
BEGIN
    SELECT RAISE(ABORT, 'a decision''s action is immutable');
END;

-- API ownership is assigned immediately after the canonical Session/Run row is
-- inserted, so NULL -> set remains legal. Once assigned, neither the owning
-- agent nor the caller-facing idempotency key scope may move.
CREATE TRIGGER sessions_api_ownership_is_immutable_once_set
BEFORE UPDATE OF owner_agent_id, project_scope ON sessions
WHEN (OLD.owner_agent_id IS NOT NULL OR OLD.project_scope IS NOT NULL)
 AND (NEW.owner_agent_id IS NOT OLD.owner_agent_id
   OR NEW.project_scope IS NOT OLD.project_scope)
BEGIN
    SELECT RAISE(ABORT, 'a session''s API owner and project key are immutable');
END;

CREATE TRIGGER runs_api_ownership_is_immutable_once_set
BEFORE UPDATE OF owner_agent_id, project_scope ON runs
WHEN (OLD.owner_agent_id IS NOT NULL OR OLD.project_scope IS NOT NULL)
 AND (NEW.owner_agent_id IS NOT OLD.owner_agent_id
   OR NEW.project_scope IS NOT OLD.project_scope)
BEGIN
    SELECT RAISE(ABORT, 'a run''s API owner and project key are immutable');
END;
