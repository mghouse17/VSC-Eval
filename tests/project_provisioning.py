"""Shared explicit-Project provisioning for tests.

Phase 2 requires Projects to exist before an agent can use their key
(docs/phase2-scope.md §10.2). Tests that used to rely on a Project appearing
implicitly on first use call :func:`provision_project` instead.

Deliberately written to be correct **both** while the deprecated implicit
path still exists and after it is removed: provisioning first makes the
implicit branch unreachable, so the same test passes either way. That is what
lets the auto-create removal land as a small diff against an already-green
suite rather than as one change that edits thirty tests and the behaviour at
the same time.
"""

from __future__ import annotations

import sqlite3
from typing import Iterable

from voscus.db.project_service import ProjectService

__all__ = ["provision_project", "provision_for_app", "DEFAULT_TEST_OPERATOR"]

DEFAULT_TEST_OPERATOR = "test-operator"


def provision_project(
    conn: sqlite3.Connection,
    *,
    project_key: str,
    agent_ids: Iterable[str],
    name: str | None = None,
    owner: str = DEFAULT_TEST_OPERATOR,
) -> str:
    """Create a Project bound to ``project_key`` and grant each agent.

    Returns the durable ``project_id``. Idempotent across repeat calls with the
    same key: an already-bound key just gains any missing grants, so fixtures
    may provision defensively without ordering themselves.

    The caller must not hold an open transaction — ``ProjectService`` opens its
    own, matching how the production routes call it.
    """
    service = ProjectService(conn)
    agents = tuple(dict.fromkeys(agent_ids))
    bound = conn.execute(
        "SELECT project_id FROM project_keys WHERE project_key = ?", (project_key,),
    ).fetchone()
    if bound is None:
        project, _ = service.create_project(
            project_key=project_key,
            name=name or f"test project {project_key}",
            owner=owner,
            grant_agent_ids=agents,
            operation_key=f"provision:{project_key}",
        )
        conn.commit()
        return project.project_id

    project_id = bound["project_id"]
    for agent_id in agents:
        service.grant_agent(
            project_id=project_id, agent_id=agent_id,
            project_key=project_key, actor_id=owner,
        )
    conn.commit()
    return project_id


def provision_for_app(app, *, project_key: str, agent_ids: Iterable[str], **kwargs) -> str:
    """:func:`provision_project` against a Flask app's database connection."""
    return provision_project(
        app.config["VOSCUS_DB_SERVICE"].connection,
        project_key=project_key, agent_ids=agent_ids, **kwargs,
    )
