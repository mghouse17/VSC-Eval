"""Seeding the child records a Session's guard and summary reason about.

Actions, Decisions and Executions are written through raw SQL here on purpose.
The production creation paths are exercised by their own suites; what these
tests need is *shapes*, including ones the current writers do not emit but a
real database legitimately holds -- an Execution whose ``session_id`` is NULL
because ``POST /executions`` passes only ``project_id``, a Run belonging to
another agent, a linked Action from a second agent under a shared Session.

Keeping the shapes in one module means the guard suite and the summary suite
disagree about none of them.
"""

from __future__ import annotations

import sqlite3
from uuid import uuid4

__all__ = [
    "insert_action",
    "insert_decision",
    "insert_execution",
    "insert_run_row",
    "insert_session_row",
    "project_id_for",
]


def project_id_for(conn: sqlite3.Connection, project_key: str) -> str:
    return conn.execute(
        "SELECT project_id FROM project_keys WHERE project_key = ?", (project_key,),
    ).fetchone()["project_id"]


def insert_session_row(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection, *, project_id: str, started_at: str,
    owner_agent_id: str = "agent-1", project_scope: str = "project-1",
    status: str = "active", session_id: str | None = None,
) -> str:
    """A Session whose ``started_at`` is exactly the value given.

    Written directly because migration 041 makes ``started_at`` immutable, so a
    test needing several Sessions on one instant -- the case that proves the
    cursor tiebreak is doing real work -- must set it at INSERT or not at all.
    """
    session_id = session_id or f"session-{uuid4()}"
    conn.execute(
        """INSERT INTO sessions (
               session_id, project_id, actor_json, source, status, started_at,
               owner_agent_id, project_scope
           ) VALUES (?, ?, ?, 'api', ?, ?, ?, ?)""",
        (
            session_id, project_id,
            f'{{"actor_type": "agent", "actor_id": "{owner_agent_id}",'
            f' "agent_name": "codex"}}',
            status, started_at, owner_agent_id, project_scope,
        ),
    )
    conn.commit()
    return session_id


def insert_action(
    conn: sqlite3.Connection, *, project_id: str, session_id: str | None,
    run_id: str | None, agent_id: str = "agent-1",
    created_at: str = "2099-01-01 00:00:00", action_id: str | None = None,
) -> str:
    """One Action, linked or standalone.

    Migration 033 requires the hierarchy to be wholly present or wholly absent,
    so ``session_id`` and ``run_id`` move together.
    """
    action_id = action_id or f"action-{uuid4()}"
    conn.execute(
        """INSERT INTO actions (
               action_id, timestamp, agent_id, action_type, target_system,
               target_resource, payload_json, created_at,
               project_id, session_id, run_id
           ) VALUES (?, '2020-01-01T00:00:00+00:00', ?, 'file_write', 'filesystem',
                     '/tmp/child', '{}', ?, ?, ?, ?)""",
        (action_id, agent_id, created_at, project_id, session_id, run_id),
    )
    conn.commit()
    return action_id


def insert_decision(
    conn: sqlite3.Connection, *, action_id: str, project_id: str,
    session_id: str | None, run_id: str | None,
    created_at: str = "2099-01-01 00:00:00", decision_id: str | None = None,
) -> str:
    decision_id = decision_id or f"decision-{uuid4()}"
    conn.execute(
        """INSERT INTO decisions (
               decision_id, action_id, decision, triggered_rules_json,
               risk_scores_json, blast_radius_json, created_at,
               project_id, session_id, run_id
           ) VALUES (?, ?, 'ALLOW', '[]', '{"overall_risk": 0.1}', '{}', ?, ?, ?, ?)""",
        (decision_id, action_id, created_at, project_id, session_id, run_id),
    )
    conn.commit()
    return decision_id


def insert_execution(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection, *, action_id: str, decision_id: str,
    status: str = "pending", project_id: str | None = None,
    session_id: str | None = None, run_id: str | None = None,
    execution_id: str | None = None, created_at: str = "2099-01-01 00:00:00",
) -> str:
    """One Execution, with its linkage columns exactly as given.

    ``session_id`` and ``run_id`` default to NULL, which is what the ordinary
    HTTP creation path produces: it passes only ``project_id``. A guard that
    trusted those columns would see nothing for a perfectly normal Execution,
    which is precisely what the Action-ancestry branch exists to catch.
    """
    execution_id = execution_id or f"execution-{uuid4()}"
    conn.execute(
        """INSERT INTO executions (
               execution_id, action_id, decision_id, status, executor_type,
               executor_id, request_id, request_fingerprint, idempotency_key,
               project_id, session_id, run_id, created_at
           ) VALUES (?, ?, ?, ?, 'connector', 'exec-1', ?, ?, ?, ?, ?, ?, ?)""",
        (
            execution_id, action_id, decision_id, status,
            f"req-{execution_id}", f"fp-{execution_id}", f"idem-{execution_id}",
            project_id, session_id, run_id, created_at,
        ),
    )
    conn.commit()
    return execution_id


def insert_run_row(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection, *, project_id: str, session_id: str,
    owner_agent_id: str | None = "agent-1", status: str = "running",
    created_at: str = "2099-01-01 00:00:00", objective: str = "seeded",
    run_id: str | None = None, started_at: str | None = "2099-01-01 00:00:00",
) -> str:
    """A Run written directly, so its ``created_at``, owner and status are exact.

    ``owner_agent_id=None`` produces an ownerless Phase 1-era row: legal,
    readable through the domain store, and never visible on the agent surface.
    """
    run_id = run_id or f"run-{uuid4()}"
    conn.execute(
        """INSERT INTO runs (
               run_id, session_id, project_id, run_type, status, objective,
               initiated_by, started_at, created_at, updated_at,
               owner_agent_id, metadata_json
           ) VALUES (?, ?, ?, 'agent_task', ?, ?, 'agent-1', ?, ?, ?, ?, '{}')""",
        (
            run_id, session_id, project_id, status, objective,
            started_at, created_at, created_at, owner_agent_id,
        ),
    )
    conn.commit()
    return run_id
