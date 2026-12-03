-- voscus:atomic
--
-- Migration 035: Action parentage as a graph, and Action origin provenance.
--
-- TWO independent changes that ship together because both are provenance:
--
--   1. action_relationships — the SOLE authoritative representation of Action
--      parentage. There is deliberately no actions.parent_action_id and there
--      never will be: two places holding the same edge is two truths with no
--      tiebreaker (docs/phase2-scope.md 10.5).
--
--   2. actions.initiated_by — the ORIGIN CATEGORY that started an Action,
--      which is not the same thing as who performed it (10.4).
--
-- ---------------------------------------------------------------------------
-- 1. action_relationships
-- ---------------------------------------------------------------------------
--
-- PARENT_OF ONLY, for now. The CHECK admits exactly one value; the other six
-- Phase 2 relationship types are their own chunk.
--
-- Widening later is NOT a one-line edit: SQLite cannot alter a table-level
-- CHECK in place, so admitting the remaining types requires an
-- atomic:rebuild of this table (the 027/031/033 pattern). That is accepted
-- Phase 2 cost and is deliberately not dodged by adding a relationship-type
-- lookup table nobody needs yet.
--
-- Four enforcement layers, each answering what the others cannot:
--
--   FOREIGN KEYS  the referenced Project and both Actions exist
--   CHECK/UNIQUE  no self-parent, no duplicate edge
--   partial index a child has at most one parent
--   TRIGGERS      both Actions belong to THAT Project, and no cycle forms
--
-- The triggers are the only layer that can cross tables. Without them, direct
-- SQL writes a perfectly valid-looking lie: every FK satisfied, correct shape,
-- and a parent from a different Project or a cycle in the causal graph.
--
-- Legacy/standalone Actions cannot participate. That is enforced by the
-- membership trigger requiring both Actions to be FULLY Phase 2 linked — NOT
-- by project_id NOT NULL, which only scopes the relationship row itself and
-- proves nothing about what the referenced Actions belong to.

CREATE TABLE action_relationships (
    relationship_id   TEXT NOT NULL PRIMARY KEY,
    project_id        TEXT NOT NULL,
    from_action_id    TEXT NOT NULL,          -- the parent
    to_action_id      TEXT NOT NULL,          -- the child
    relationship_type TEXT NOT NULL,
    created_by        TEXT NOT NULL,
    created_at        TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    evidence_json     TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (project_id)     REFERENCES projects (project_id),
    FOREIGN KEY (from_action_id) REFERENCES actions (action_id),
    FOREIGN KEY (to_action_id)   REFERENCES actions (action_id),
    CHECK (relationship_type = 'PARENT_OF'),
    CHECK (from_action_id <> to_action_id),
    UNIQUE (from_action_id, to_action_id, relationship_type)
);

CREATE INDEX idx_action_relationships_from ON action_relationships (from_action_id);
CREATE INDEX idx_action_relationships_to   ON action_relationships (to_action_id);
CREATE INDEX idx_action_relationships_project
    ON action_relationships (project_id);

-- A child has at most one parent (10.5 multiplicity). A partial index, because
-- SQLite supports WHERE only on CREATE INDEX, never on an inline constraint.
CREATE UNIQUE INDEX uq_action_relationship_parent
    ON action_relationships (to_action_id)
    WHERE relationship_type = 'PARENT_OF';

-- MEMBERSHIP: both Actions must be fully Phase 2 linked and in this Project.
-- a.session_id IS NOT NULL is the "fully linked" test: migration 033's CHECK
-- makes the three hierarchy columns all-or-nothing, so one implies all three.
CREATE TRIGGER action_relationships_membership_insert
BEFORE INSERT ON action_relationships
BEGIN
    SELECT RAISE(ABORT, 'both actions must be fully linked into the relationship project')
    WHERE NOT EXISTS (
        SELECT 1
        FROM actions AS parent, actions AS child
        WHERE parent.action_id  = NEW.from_action_id
          AND child.action_id   = NEW.to_action_id
          AND parent.session_id IS NOT NULL
          AND child.session_id  IS NOT NULL
          AND parent.project_id = NEW.project_id
          AND child.project_id  = NEW.project_id
    );
END;

-- ACYCLICITY: refuse an edge whose child is already an ancestor of its parent.
-- Recursive CTE over the PARENT_OF subgraph, evaluated before the row lands.
CREATE TRIGGER action_relationships_parent_of_is_acyclic
BEFORE INSERT ON action_relationships
WHEN NEW.relationship_type = 'PARENT_OF'
BEGIN
    SELECT RAISE(ABORT, 'PARENT_OF edge would create a cycle')
    WHERE EXISTS (
        WITH RECURSIVE ancestors(action_id) AS (
            SELECT NEW.from_action_id
            UNION
            SELECT r.from_action_id
            FROM action_relationships AS r
            JOIN ancestors AS a ON r.to_action_id = a.action_id
            WHERE r.relationship_type = 'PARENT_OF'
        )
        SELECT 1 FROM ancestors WHERE action_id = NEW.to_action_id
    );
END;

-- APPEND-ONLY: a causal assertion is history. Same stance, and the same
-- mechanism, as audit_log's prevent_audit_log_update/_delete.
CREATE TRIGGER prevent_action_relationships_update
BEFORE UPDATE ON action_relationships
BEGIN
    SELECT RAISE(ABORT, 'action_relationships is append-only');
END;

CREATE TRIGGER prevent_action_relationships_delete
BEFORE DELETE ON action_relationships
BEGIN
    SELECT RAISE(ABORT, 'action_relationships is append-only');
END;

-- ---------------------------------------------------------------------------
-- 2. actions.initiated_by
-- ---------------------------------------------------------------------------
--
-- Origin CATEGORY, never actor identity — that is actors' own columns and
-- ActorRef. Nullable because every pre-035 row has no recorded origin, and
-- because the guarded paths deliberately leave it unset rather than guessing
-- (the same normalizer serves an SDK agent and a direct API caller).
--
-- A column rather than only audit metadata: 10.4's whole rationale is
-- provenance "queryable without parsing free-form logs", which a value living
-- inside metadata_json cannot satisfy.
--
-- The CHECK is deliberate. The vocabulary is ratified, so there is no reason
-- for the authoritative store to accept arbitrary text; verified that this
-- SQLite build both accepts and enforces a CHECK on ADD COLUMN.
ALTER TABLE actions ADD COLUMN initiated_by TEXT
    CHECK (
        initiated_by IS NULL
        OR initiated_by IN (
            'agent', 'operator', 'policy_system',
            'recovery_system', 'connector', 'external_api'
        )
    );

CREATE INDEX idx_actions_initiated_by ON actions (initiated_by);
