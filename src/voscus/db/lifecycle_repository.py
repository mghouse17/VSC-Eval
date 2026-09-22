"""Scoped repositories for agent-owned Session, Run, and Action reads.

Lifecycle policy stays in :mod:`voscus.db.lifecycle_service`; this module owns
only SQL and keyset-page mechanics.  Every public method requires an
``AgentProjectScope``.  There is no optional identity and no flag that turns an
agent read into a Project-wide operator read.
"""

from __future__ import annotations

import sqlite3
from typing import Any, Protocol, runtime_checkable

from voscus.db.listing import (
    NORMALIZED_INSTANT,
    ActionQuery,
    OrderSpec,
    RunQuery,
    SessionQuery,
    assert_sortable,
)
from voscus.db.scopes import AgentProjectScope

__all__ = [
    "AgentReadRepository",
    "ActionReadRepository",
    "RunReadRepository",
    "SessionReadRepository",
    "SqliteAgentReadRepository",
]

PagePosition = tuple[str, str] | None


@runtime_checkable
class SessionReadRepository(Protocol):
    """Persistence interface for agent-owned Session list reads."""

    def get_session(
        self, *, scope: AgentProjectScope, session_id: str,
    ) -> sqlite3.Row | None: ...

    def list_sessions(
        self, *, scope: AgentProjectScope, query: SessionQuery, cursor: Any = None,
    ) -> tuple[list[sqlite3.Row], PagePosition]: ...


@runtime_checkable
class RunReadRepository(Protocol):
    """Persistence interface for agent-owned Run list reads."""

    def get_run(
        self, *, scope: AgentProjectScope, run_id: str,
    ) -> sqlite3.Row | None: ...

    def list_runs(
        self, *, scope: AgentProjectScope, query: RunQuery, cursor: Any = None,
    ) -> tuple[list[sqlite3.Row], PagePosition]: ...


@runtime_checkable
class ActionReadRepository(Protocol):
    """Persistence interface for agent-owned Action list reads."""

    def list_actions(
        self, *, scope: AgentProjectScope, query: ActionQuery, cursor: Any = None,
    ) -> tuple[list[sqlite3.Row], PagePosition]: ...


@runtime_checkable
class AgentReadRepository(
    SessionReadRepository, RunReadRepository, ActionReadRepository, Protocol,
):
    """Complete read dependency required by the lifecycle service."""


def _paginate(rows, limit: int, id_column: str):
    """Trim an over-fetched page and derive its stable next position."""
    assert_sortable(rows, column="_sort_value")
    if len(rows) <= limit:
        return list(rows), None
    page = list(rows[:limit])
    last = page[-1]
    return page, (last["_sort_value"], last[id_column])


class SqliteAgentReadRepository(
    SessionReadRepository, RunReadRepository, ActionReadRepository,
):
    """SQLite implementation of the three agent-owned read interfaces."""

    SESSION_ORDER = OrderSpec("started_at", "session_id", descending=False)
    RUN_ORDER = OrderSpec("created_at", "run_id", descending=True)
    ACTION_ORDER = OrderSpec("created_at", "action_id", descending=True)

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def get_session(
        self, *, scope: AgentProjectScope, session_id: str,
    ) -> sqlite3.Row | None:
        return self._conn.execute(
            """SELECT * FROM sessions WHERE session_id = ?
               AND owner_agent_id = ? AND project_id = ?""",
            (session_id, scope.agent_id, scope.project_id),
        ).fetchone()

    def get_run(
        self, *, scope: AgentProjectScope, run_id: str,
    ) -> sqlite3.Row | None:
        return self._conn.execute(
            """SELECT * FROM runs WHERE run_id = ?
               AND owner_agent_id = ? AND project_id = ?""",
            (run_id, scope.agent_id, scope.project_id),
        ).fetchone()

    def list_sessions(
        self, *, scope: AgentProjectScope, query: SessionQuery, cursor=None,
    ) -> tuple[list[sqlite3.Row], PagePosition]:
        order = self.SESSION_ORDER
        clauses = ["project_id = ?", "owner_agent_id = ?"]
        params: list[Any] = [scope.project_id, scope.agent_id]
        if query.status is not None:
            clauses.append("status = ?")
            params.append(query.status)
        for date_range, column in (
            (query.started, "started_at"), (query.ended, "ended_at"),
        ):
            range_clauses, range_params = date_range.clauses(
                NORMALIZED_INSTANT.format(column=column)
            )
            clauses.extend(range_clauses)
            params.extend(range_params)
        if cursor is not None:
            keyset, keyset_params = order.keyset_clause(cursor)
            clauses.append(keyset)
            params.extend(keyset_params)
        rows = self._conn.execute(
            f"""SELECT *, {order.normalized_sort} AS _sort_value FROM sessions
                 WHERE {' AND '.join(clauses)}
                 {order.order_by()} LIMIT ?""",  # nosec B608 - fixed names
            (*params, query.limit + 1),
        ).fetchall()
        return _paginate(rows, query.limit, "session_id")

    def list_runs(
        self, *, scope: AgentProjectScope, query: RunQuery, cursor=None,
    ) -> tuple[list[sqlite3.Row], PagePosition]:
        order = self.RUN_ORDER
        clauses = ["project_id = ?", "owner_agent_id = ?"]
        params: list[Any] = [scope.project_id, scope.agent_id]
        if query.session_id is not None:
            clauses.append("session_id = ?")
            params.append(query.session_id)
        if query.status is not None:
            clauses.append("status = ?")
            params.append(query.status)
        for date_range, column in (
            (query.created, "created_at"), (query.started, "started_at"),
            (query.completed, "completed_at"),
        ):
            range_clauses, range_params = date_range.clauses(
                NORMALIZED_INSTANT.format(column=column)
            )
            clauses.extend(range_clauses)
            params.extend(range_params)
        if cursor is not None:
            keyset, keyset_params = order.keyset_clause(cursor)
            clauses.append(keyset)
            params.extend(keyset_params)
        rows = self._conn.execute(
            f"""SELECT *, {order.normalized_sort} AS _sort_value FROM runs
                 WHERE {' AND '.join(clauses)}
                 {order.order_by()} LIMIT ?""",  # nosec B608 - fixed names
            (*params, query.limit + 1),
        ).fetchall()
        return _paginate(rows, query.limit, "run_id")

    @staticmethod
    def _action_clauses(query, *, extra, params):
        clauses = list(extra)
        if query.session_id is not None:
            clauses.append("a.session_id = ?")
            params.append(query.session_id)
        if query.run_id is not None:
            clauses.append("a.run_id = ?")
            params.append(query.run_id)
        if query.action_type is not None:
            clauses.append("a.action_type = ?")
            params.append(query.action_type)
        range_clauses, range_params = query.created.clauses(
            NORMALIZED_INSTANT.format(column="a.created_at")
        )
        clauses.extend(range_clauses)
        params.extend(range_params)
        exists, exists_params = query.decision_exists_clause(
            risk_column="d2.risk_scores_json"
        )
        if exists:
            clauses.append(exists)
            params.extend(exists_params)
        return clauses

    def list_actions(
        self, *, scope: AgentProjectScope, query: ActionQuery, cursor=None,
    ) -> tuple[list[sqlite3.Row], PagePosition]:
        order = self.ACTION_ORDER
        params: list[Any] = [scope.project_id, scope.agent_id]
        clauses = self._action_clauses(
            query,
            extra=["a.project_id = ?", "a.agent_id = ?"],
            params=params,
        )
        if cursor is not None:
            keyset, keyset_params = order.keyset_clause(cursor)
            clauses.append(keyset)
            params.extend(keyset_params)
        rows = self._conn.execute(
            f"""SELECT a.*, {order.normalized_sort} AS _sort_value
                  FROM actions AS a
                 WHERE {' AND '.join(clauses)}
                 {order.order_by()} LIMIT ?""",  # nosec B608 - fixed names
            (*params, query.limit + 1),
        ).fetchall()
        return _paginate(rows, query.limit, "action_id")
