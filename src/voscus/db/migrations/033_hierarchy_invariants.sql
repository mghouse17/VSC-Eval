-- voscus:atomic:rebuild
--
-- Migration 033: Phase 2 hierarchy invariants for actions and decisions.
--
-- An Action is either wholly OUTSIDE the Session/Run hierarchy or wholly
-- INSIDE it. There is no third shape (docs/phase2-scope.md 5.4, 10.6):
--
--     (project_id, session_id, run_id) = (NULL, NULL, NULL)   standalone
--     (project_id, session_id, run_id) = (set,  set,  set )   Phase 2 managed
--
-- Three enforcement layers, each answering a question the others cannot:
--
--     CHECK        the hierarchy is completely absent or completely present
--     FOREIGN KEYS every referenced Project / Session / Run actually exists
--     TRIGGERS     those existing rows belong to the SAME hierarchy, and the
--                  linkage is never changed once written
--
-- A CHECK alone would accept (nonexistent-uuid, nonexistent-uuid,
-- nonexistent-uuid): correctly shaped, entirely fictional. FKs alone would
-- accept a real Session from Project A beside a real Run from Session B: every
-- reference valid, the membership a lie. Only the triggers can cross tables,
-- because SQLite CHECK cannot subquery but trigger bodies can.
--
-- FKs are Phase 1 compatible: SQLite foreign keys ignore NULL, so standalone
-- rows are unaffected. They are enforced rather than decorative because
-- voscus.db.store.connect_db sets `PRAGMA foreign_keys = ON`.
--
-- NOT applied to `executions`, which legitimately carries project-only rows
-- (its project scopes an idempotency key that may precede any session).
--
-- This is the FIRST rebuild of `actions` and of `decisions`. Both are
-- FK-referenced by other tables (decisions -> actions; executions and
-- audit_log -> both). Migration 027, which rebuilt `sessions` under the same
-- FK-referenced conditions, is the precedent: foreign_keys is OFF for the
-- drop/rename and `PRAGMA foreign_key_check` runs before COMMIT.
--
-- FAIL CLOSED. Three preflight assertions per table, one per layer, each named
-- for the invariant it protects so the raised IntegrityError identifies the
-- cause without cross-referencing this file. Historical rows are never
-- rewritten or deleted: a database that violates an invariant is reported, not
-- repaired, because only an operator can know which parent was intended.

-- ---------------------------------------------------------------------------
-- Preflight 1/3 — SHAPE. No partially linked row may exist.
-- ---------------------------------------------------------------------------

DROP TABLE IF EXISTS temp._m033_ABORT_action_hierarchy_is_partially_linked;

CREATE TEMP TABLE _m033_ABORT_action_hierarchy_is_partially_linked (
    every_action_is_fully_linked_or_unlinked INTEGER NOT NULL
        CHECK (every_action_is_fully_linked_or_unlinked = 1)
);

INSERT INTO temp._m033_ABORT_action_hierarchy_is_partially_linked (
    every_action_is_fully_linked_or_unlinked
)
SELECT CASE WHEN NOT EXISTS (
    SELECT 1 FROM actions
    WHERE NOT (
        (project_id IS NULL AND session_id IS NULL AND run_id IS NULL)
        OR (project_id IS NOT NULL AND session_id IS NOT NULL AND run_id IS NOT NULL)
    )
) THEN 1 ELSE 0 END;

DROP TABLE temp._m033_ABORT_action_hierarchy_is_partially_linked;

DROP TABLE IF EXISTS temp._m033_ABORT_decision_hierarchy_is_partially_linked;

CREATE TEMP TABLE _m033_ABORT_decision_hierarchy_is_partially_linked (
    every_decision_is_fully_linked_or_unlinked INTEGER NOT NULL
        CHECK (every_decision_is_fully_linked_or_unlinked = 1)
);

INSERT INTO temp._m033_ABORT_decision_hierarchy_is_partially_linked (
    every_decision_is_fully_linked_or_unlinked
)
SELECT CASE WHEN NOT EXISTS (
    SELECT 1 FROM decisions
    WHERE NOT (
        (project_id IS NULL AND session_id IS NULL AND run_id IS NULL)
        OR (project_id IS NOT NULL AND session_id IS NOT NULL AND run_id IS NOT NULL)
    )
) THEN 1 ELSE 0 END;

DROP TABLE temp._m033_ABORT_decision_hierarchy_is_partially_linked;

-- ---------------------------------------------------------------------------
-- Preflight 2/3 — EXISTENCE. Every referenced row must be present. Checked
-- explicitly so a dangling id names itself, rather than surfacing as a generic
-- foreign_key_check abort at the very end of the rebuild.
-- ---------------------------------------------------------------------------

DROP TABLE IF EXISTS temp._m033_ABORT_action_hierarchy_id_is_dangling;

CREATE TEMP TABLE _m033_ABORT_action_hierarchy_id_is_dangling (
    every_action_hierarchy_id_exists INTEGER NOT NULL
        CHECK (every_action_hierarchy_id_exists = 1)
);

INSERT INTO temp._m033_ABORT_action_hierarchy_id_is_dangling (
    every_action_hierarchy_id_exists
)
SELECT CASE WHEN NOT EXISTS (
    SELECT 1 FROM actions AS a
    WHERE a.session_id IS NOT NULL
      AND (
          NOT EXISTS (SELECT 1 FROM projects p WHERE p.project_id = a.project_id)
       OR NOT EXISTS (SELECT 1 FROM sessions s WHERE s.session_id = a.session_id)
       OR NOT EXISTS (SELECT 1 FROM runs r     WHERE r.run_id     = a.run_id)
      )
) THEN 1 ELSE 0 END;

DROP TABLE temp._m033_ABORT_action_hierarchy_id_is_dangling;

DROP TABLE IF EXISTS temp._m033_ABORT_decision_hierarchy_id_is_dangling;

CREATE TEMP TABLE _m033_ABORT_decision_hierarchy_id_is_dangling (
    every_decision_hierarchy_id_exists INTEGER NOT NULL
        CHECK (every_decision_hierarchy_id_exists = 1)
);

INSERT INTO temp._m033_ABORT_decision_hierarchy_id_is_dangling (
    every_decision_hierarchy_id_exists
)
SELECT CASE WHEN NOT EXISTS (
    SELECT 1 FROM decisions AS d
    WHERE d.session_id IS NOT NULL
      AND (
          NOT EXISTS (SELECT 1 FROM projects p WHERE p.project_id = d.project_id)
       OR NOT EXISTS (SELECT 1 FROM sessions s WHERE s.session_id = d.session_id)
       OR NOT EXISTS (SELECT 1 FROM runs r     WHERE r.run_id     = d.run_id)
      )
) THEN 1 ELSE 0 END;

DROP TABLE temp._m033_ABORT_decision_hierarchy_id_is_dangling;

-- ---------------------------------------------------------------------------
-- Preflight 3/3 — MEMBERSHIP. The referenced rows must form ONE hierarchy.
-- Without this a database carrying old cross-hierarchy corruption would pass
-- 033, and the new services could then neither create such a row nor repair it.
-- ---------------------------------------------------------------------------

DROP TABLE IF EXISTS temp._m033_ABORT_action_hierarchy_is_inconsistent;

CREATE TEMP TABLE _m033_ABORT_action_hierarchy_is_inconsistent (
    every_action_hierarchy_is_one_tree INTEGER NOT NULL
        CHECK (every_action_hierarchy_is_one_tree = 1)
);

INSERT INTO temp._m033_ABORT_action_hierarchy_is_inconsistent (
    every_action_hierarchy_is_one_tree
)
SELECT CASE WHEN NOT EXISTS (
    SELECT 1 FROM actions AS a
    JOIN sessions AS s ON s.session_id = a.session_id
    JOIN runs     AS r ON r.run_id     = a.run_id
    WHERE a.session_id IS NOT NULL
      AND (
          s.project_id <> a.project_id
       OR r.session_id <> a.session_id
       OR r.project_id <> a.project_id
      )
) THEN 1 ELSE 0 END;

DROP TABLE temp._m033_ABORT_action_hierarchy_is_inconsistent;

DROP TABLE IF EXISTS temp._m033_ABORT_decision_hierarchy_is_inconsistent;

CREATE TEMP TABLE _m033_ABORT_decision_hierarchy_is_inconsistent (
    every_decision_hierarchy_is_one_tree INTEGER NOT NULL
        CHECK (every_decision_hierarchy_is_one_tree = 1)
);

-- Two conditions: the decision's own triple must be one tree, AND it must equal
-- its Action's persisted triple, which is authoritative.
INSERT INTO temp._m033_ABORT_decision_hierarchy_is_inconsistent (
    every_decision_hierarchy_is_one_tree
)
SELECT CASE WHEN NOT EXISTS (
    SELECT 1 FROM decisions AS d
    JOIN actions  AS a ON a.action_id  = d.action_id
    LEFT JOIN sessions AS s ON s.session_id = d.session_id
    LEFT JOIN runs     AS r ON r.run_id     = d.run_id
    WHERE d.session_id IS NOT NULL
      AND (
          s.project_id <> d.project_id
       OR r.session_id <> d.session_id
       OR r.project_id <> d.project_id
       OR a.project_id IS NOT d.project_id
       OR a.session_id IS NOT d.session_id
       OR a.run_id     IS NOT d.run_id
      )
) THEN 1 ELSE 0 END;

DROP TABLE temp._m033_ABORT_decision_hierarchy_is_inconsistent;

-- ---------------------------------------------------------------------------
-- Two triggers on `executions` (migration 030) JOIN `decisions` in their
-- bodies. Dropping the table out from under them leaves SQLite unable to
-- prepare them -- "no such table: main.decisions" -- so they are dropped here
-- and recreated BYTE-IDENTICALLY after the rebuild. They are the ESCALATE
-- single-use authorization guard; losing them would silently remove the
-- Phase 1 enforcement boundary, so their recreation is not optional.
-- ---------------------------------------------------------------------------

DROP TRIGGER executions_escalate_authorization_requires_consumed_approval_insert;
DROP TRIGGER executions_escalate_authorization_requires_consumed_approval_update;

-- ---------------------------------------------------------------------------
-- Rebuild `actions` with the shape CHECK and the three hierarchy FKs.
-- Column order and types are preserved exactly; only constraints are added.
-- ---------------------------------------------------------------------------

CREATE TABLE actions_v33 (
    action_id       TEXT NOT NULL PRIMARY KEY,
    timestamp       TEXT NOT NULL,
    agent_id        TEXT NOT NULL,
    action_type     TEXT NOT NULL,
    target_system   TEXT NOT NULL,
    target_resource TEXT NOT NULL,
    payload_json    TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    project_id      TEXT,
    session_id      TEXT,
    run_id          TEXT,
    schema_version  TEXT NOT NULL DEFAULT '0.2.0',
    FOREIGN KEY (project_id) REFERENCES projects (project_id),
    FOREIGN KEY (session_id) REFERENCES sessions (session_id),
    FOREIGN KEY (run_id)     REFERENCES runs (run_id),
    CHECK (
        (project_id IS NULL AND session_id IS NULL AND run_id IS NULL)
        OR (project_id IS NOT NULL AND session_id IS NOT NULL AND run_id IS NOT NULL)
    )
);

INSERT INTO actions_v33 (
    action_id, timestamp, agent_id, action_type, target_system,
    target_resource, payload_json, created_at,
    project_id, session_id, run_id, schema_version
)
SELECT
    action_id, timestamp, agent_id, action_type, target_system,
    target_resource, payload_json, created_at,
    project_id, session_id, run_id, schema_version
FROM actions
ORDER BY rowid ASC;

DROP TABLE IF EXISTS temp._m033_actions_rowcount_assert;

CREATE TEMP TABLE _m033_actions_rowcount_assert (
    copied_all INTEGER NOT NULL CHECK (copied_all = 1)
);

INSERT INTO temp._m033_actions_rowcount_assert (copied_all)
SELECT CASE
    WHEN (SELECT COUNT(*) FROM actions_v33) = (SELECT COUNT(*) FROM actions)
    THEN 1 ELSE 0
END;

DROP TABLE temp._m033_actions_rowcount_assert;

DROP TABLE actions;

ALTER TABLE actions_v33 RENAME TO actions;

CREATE INDEX IF NOT EXISTS idx_actions_agent_id      ON actions (agent_id);
CREATE INDEX IF NOT EXISTS idx_actions_timestamp     ON actions (timestamp);
CREATE INDEX IF NOT EXISTS idx_actions_action_type   ON actions (action_type);
CREATE INDEX IF NOT EXISTS idx_actions_target_system ON actions (target_system);
CREATE INDEX IF NOT EXISTS idx_actions_created_at    ON actions (created_at);
CREATE INDEX IF NOT EXISTS idx_actions_project_id    ON actions (project_id);
CREATE INDEX IF NOT EXISTS idx_actions_session_id    ON actions (session_id);
CREATE INDEX IF NOT EXISTS idx_actions_run_id        ON actions (run_id);

-- ---------------------------------------------------------------------------
-- Rebuild `decisions`, same treatment, preserving its existing action FK.
-- ---------------------------------------------------------------------------

CREATE TABLE decisions_v33 (
    decision_id          TEXT NOT NULL PRIMARY KEY,
    action_id            TEXT NOT NULL,
    decision             TEXT NOT NULL,
    triggered_rules_json TEXT NOT NULL,
    risk_scores_json     TEXT NOT NULL,
    blast_radius_json    TEXT NOT NULL,
    explanation_json     TEXT,
    created_at           TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    policy_version       TEXT NOT NULL DEFAULT 'unknown',
    project_id           TEXT,
    session_id           TEXT,
    run_id               TEXT,
    schema_version       TEXT NOT NULL DEFAULT '1.0',
    FOREIGN KEY (action_id)  REFERENCES actions (action_id),
    FOREIGN KEY (project_id) REFERENCES projects (project_id),
    FOREIGN KEY (session_id) REFERENCES sessions (session_id),
    FOREIGN KEY (run_id)     REFERENCES runs (run_id),
    CHECK (
        (project_id IS NULL AND session_id IS NULL AND run_id IS NULL)
        OR (project_id IS NOT NULL AND session_id IS NOT NULL AND run_id IS NOT NULL)
    )
);

INSERT INTO decisions_v33 (
    decision_id, action_id, decision, triggered_rules_json, risk_scores_json,
    blast_radius_json, explanation_json, created_at, policy_version,
    project_id, session_id, run_id, schema_version
)
SELECT
    decision_id, action_id, decision, triggered_rules_json, risk_scores_json,
    blast_radius_json, explanation_json, created_at, policy_version,
    project_id, session_id, run_id, schema_version
FROM decisions
ORDER BY rowid ASC;

DROP TABLE IF EXISTS temp._m033_decisions_rowcount_assert;

CREATE TEMP TABLE _m033_decisions_rowcount_assert (
    copied_all INTEGER NOT NULL CHECK (copied_all = 1)
);

INSERT INTO temp._m033_decisions_rowcount_assert (copied_all)
SELECT CASE
    WHEN (SELECT COUNT(*) FROM decisions_v33) = (SELECT COUNT(*) FROM decisions)
    THEN 1 ELSE 0
END;

DROP TABLE temp._m033_decisions_rowcount_assert;

DROP TABLE decisions;

ALTER TABLE decisions_v33 RENAME TO decisions;

CREATE INDEX IF NOT EXISTS idx_decisions_action_id  ON decisions (action_id);
CREATE INDEX IF NOT EXISTS idx_decisions_decision   ON decisions (decision);
CREATE INDEX IF NOT EXISTS idx_decisions_created_at ON decisions (created_at);
CREATE INDEX IF NOT EXISTS idx_decisions_project_id ON decisions (project_id);
CREATE INDEX IF NOT EXISTS idx_decisions_run_id     ON decisions (run_id);

-- ---------------------------------------------------------------------------
-- Restore the migration 030 ESCALATE authorization triggers, unchanged.
-- ---------------------------------------------------------------------------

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

-- ---------------------------------------------------------------------------
-- Cross-table MEMBERSHIP triggers. INSERT and UPDATE both, because direct SQL
-- can do either; today's code only ever links via UPDATE, so an INSERT-only
-- trigger would leave the easier hole open.
-- ---------------------------------------------------------------------------

CREATE TRIGGER actions_hierarchy_must_be_one_tree_insert
BEFORE INSERT ON actions
WHEN NEW.session_id IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'action hierarchy must reference one project, session and run')
    WHERE NOT EXISTS (
        SELECT 1 FROM sessions AS s JOIN runs AS r ON r.session_id = s.session_id
        WHERE s.session_id = NEW.session_id
          AND s.project_id = NEW.project_id
          AND r.run_id     = NEW.run_id
          AND r.project_id = NEW.project_id
    );
END;

CREATE TRIGGER actions_hierarchy_must_be_one_tree_update
BEFORE UPDATE ON actions
WHEN NEW.session_id IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'action hierarchy must reference one project, session and run')
    WHERE NOT EXISTS (
        SELECT 1 FROM sessions AS s JOIN runs AS r ON r.session_id = s.session_id
        WHERE s.session_id = NEW.session_id
          AND s.project_id = NEW.project_id
          AND r.run_id     = NEW.run_id
          AND r.project_id = NEW.project_id
    );
END;

-- A fully linked Decision must additionally match its Action's persisted
-- hierarchy, which is authoritative. An UNLINKED decision under a linked action
-- stays legal: it claims nothing, and it is an existing tested state.
CREATE TRIGGER decisions_hierarchy_must_be_one_tree_insert
BEFORE INSERT ON decisions
WHEN NEW.session_id IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'decision hierarchy must match its action and reference one tree')
    WHERE NOT EXISTS (
        SELECT 1 FROM sessions AS s
        JOIN runs    AS r ON r.session_id = s.session_id
        JOIN actions AS a ON a.action_id  = NEW.action_id
        WHERE s.session_id = NEW.session_id
          AND s.project_id = NEW.project_id
          AND r.run_id     = NEW.run_id
          AND r.project_id = NEW.project_id
          AND a.project_id IS NEW.project_id
          AND a.session_id IS NEW.session_id
          AND a.run_id     IS NEW.run_id
    );
END;

CREATE TRIGGER decisions_hierarchy_must_be_one_tree_update
BEFORE UPDATE ON decisions
WHEN NEW.session_id IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'decision hierarchy must match its action and reference one tree')
    WHERE NOT EXISTS (
        SELECT 1 FROM sessions AS s
        JOIN runs    AS r ON r.session_id = s.session_id
        JOIN actions AS a ON a.action_id  = NEW.action_id
        WHERE s.session_id = NEW.session_id
          AND s.project_id = NEW.project_id
          AND r.run_id     = NEW.run_id
          AND r.project_id = NEW.project_id
          AND a.project_id IS NEW.project_id
          AND a.session_id IS NEW.session_id
          AND a.run_id     IS NEW.run_id
    );
END;

-- ---------------------------------------------------------------------------
-- IMMUTABILITY triggers. Linkage is write-once: NULL -> set is the only legal
-- transition. Modelled on executions_binding_is_immutable_after_pending (030).
-- ---------------------------------------------------------------------------

CREATE TRIGGER actions_hierarchy_is_immutable_once_linked
BEFORE UPDATE ON actions
WHEN OLD.session_id IS NOT NULL
 AND (NEW.project_id IS NOT OLD.project_id
   OR NEW.session_id IS NOT OLD.session_id
   OR NEW.run_id     IS NOT OLD.run_id)
BEGIN
    SELECT RAISE(ABORT, 'an action''s project, session and run are immutable once linked');
END;

CREATE TRIGGER decisions_hierarchy_is_immutable_once_linked
BEFORE UPDATE ON decisions
WHEN OLD.session_id IS NOT NULL
 AND (NEW.project_id IS NOT OLD.project_id
   OR NEW.session_id IS NOT OLD.session_id
   OR NEW.run_id     IS NOT OLD.run_id)
BEGIN
    SELECT RAISE(ABORT, 'a decision''s project, session and run are immutable once linked');
END;

-- Session and Run parentage. Already true of every code path today; these make
-- it structural, so a future generic update helper cannot quietly make the
-- columns writable.
CREATE TRIGGER sessions_project_is_immutable
BEFORE UPDATE ON sessions
WHEN NEW.project_id IS NOT OLD.project_id
BEGIN
    SELECT RAISE(ABORT, 'a session''s project is immutable');
END;

CREATE TRIGGER runs_hierarchy_is_immutable
BEFORE UPDATE ON runs
WHEN NEW.project_id IS NOT OLD.project_id
  OR NEW.session_id IS NOT OLD.session_id
BEGIN
    SELECT RAISE(ABORT, 'a run''s project and session are immutable');
END;
