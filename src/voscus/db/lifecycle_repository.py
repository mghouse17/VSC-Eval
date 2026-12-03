"""Scoped repositories for agent-owned Session, Run, and Action reads.

Lifecycle policy stays in :mod:`voscus.db.lifecycle_service`; this module owns
only SQL and keyset-page mechanics.  Every public method requires an
``AgentProjectScope``.  There is no optional identity and no flag that turns an
agent read into a Project-wide operator read.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, replace
from typing import Any, Iterable, Protocol, runtime_checkable

from voscus.db.listing import (
    NORMALIZED_INSTANT,
    ActionQuery,
    OrderSpec,
    RunQuery,
    SessionQuery,
    assert_sortable,
)
from voscus.db.scopes import AgentProjectScope
from voscus.domain_model.enums import NON_TERMINAL_RUN_STATUSES

__all__ = [
    "ActiveRunSummary",
    "AgentReadRepository",
    "ActionReadRepository",
    "RunReadRepository",
    "SessionReadRepository",
    "SessionSummary",
    "SqliteAgentReadRepository",
]

PagePosition = tuple[str, str] | None

# Open Run statuses as stored values, derived from the enum complement so a new
# RunStatus member counts as open without an edit here.
_OPEN_RUN_STATUS_VALUES: tuple[str, ...] = tuple(
    sorted(status.value for status in NON_TERMINAL_RUN_STATUSES)
)


@dataclass(frozen=True, slots=True)
class ActiveRunSummary:
    """The one open Run shown beside a Session in a list body.

    ``last_activity_at`` is deliberately absent: it is derived by
    :mod:`voscus.db.last_activity` from committed rows, and duplicating that
    derivation here would create a second answer that can disagree with the one
    the detail routes give.
    """

    run_id: str
    status: str
    objective: str | None
    started_at: str | None


@dataclass(frozen=True, slots=True)
class SessionSummary:
    """Per-Session child counts, scoped to the agent that may see them.

    Counts are **visibility** numbers on an agent-scoped list, so every one of
    them carries the agent predicate (docs/phase2-scope.md §7, "visible
    membership"). They are derived on read and never stored: §6 forbids an
    authoritative aggregate, and a stored copy could disagree with its sources.
    """

    run_count: int = 0
    active_run_count: int = 0
    action_count: int = 0
    decision_count: int = 0
    execution_count: int = 0
    active_run: ActiveRunSummary | None = None


@runtime_checkable
class SessionReadRepository(Protocol):
    """Persistence interface for agent-owned Session list reads."""

    def get_session(
        self, *, scope: AgentProjectScope, session_id: str,
    ) -> sqlite3.Row | None: ...

    def list_sessions(
        self, *, scope: AgentProjectScope, query: SessionQuery, cursor: Any = None,
    ) -> tuple[list[sqlite3.Row], PagePosition]: ...

    def session_summaries_for(
        self, *, scope: AgentProjectScope, session_ids: Iterable[str],
    ) -> dict[str, SessionSummary]: ...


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

    def session_summaries_for(
        self, *, scope: AgentProjectScope, session_ids: Iterable[str],
    ) -> dict[str, SessionSummary]:
        """Child counts and the representative open Run for a page of Sessions.

        **Two statements, whatever the page size.** Counting per Session would be
        five queries a row; this is one counts statement and one windowed pick.

        Every requested id appears in the result. A Session with no children maps
        to an all-zero :class:`SessionSummary` with ``active_run=None``, so a
        caller never has to tell "absent from the mapping" from "has nothing".
        An id outside this scope also maps to the zero summary -- the counts
        statement re-applies the ownership predicate rather than trusting the
        caller to have filtered, so a summary can never describe a Session the
        caller could not have listed.

        ``execution_count`` is a ``UNION`` of two indexed branches, never a
        cross-table ``OR``: an Execution reaches its Session either by its own
        ``session_id`` or through its Action (docs/phase2-scope.md §7), an
        ordinary HTTP-created Execution carries only the second, and one
        reachable both ways must still count once.
        """
        ids = list(dict.fromkeys(session_ids))
        if not ids:
            return {}
        summaries = {session_id: SessionSummary() for session_id in ids}
        placeholders = ", ".join("?" * len(ids))
        open_placeholders = ", ".join("?" * len(_OPEN_RUN_STATUS_VALUES))
        agent, project = scope.agent_id, scope.project_id

        counts_sql = f"""
            SELECT s.session_id AS session_id,
                   (SELECT COUNT(*) FROM runs r
                     WHERE r.session_id = s.session_id
                       AND r.owner_agent_id = ?) AS run_count,
                   (SELECT COUNT(*) FROM runs r
                     WHERE r.session_id = s.session_id
                       AND r.owner_agent_id = ?
                       AND r.status IN ({open_placeholders})) AS active_run_count,
                   (SELECT COUNT(*) FROM actions a
                     WHERE a.session_id = s.session_id
                       AND a.agent_id = ?) AS action_count,
                   (SELECT COUNT(*) FROM decisions d
                      JOIN actions a ON a.action_id = d.action_id
                     WHERE d.session_id = s.session_id
                       AND a.agent_id = ?) AS decision_count,
                   (SELECT COUNT(*) FROM (
                        SELECT e.execution_id FROM executions e
                          JOIN actions a ON a.action_id = e.action_id
                         WHERE e.session_id = s.session_id AND a.agent_id = ?
                        UNION
                        SELECT e.execution_id FROM executions e
                          JOIN actions a ON a.action_id = e.action_id
                         WHERE a.session_id = s.session_id AND a.agent_id = ?
                   )) AS execution_count
              FROM sessions s
             WHERE s.session_id IN ({placeholders})
               AND s.project_id = ? AND s.owner_agent_id = ?
        """  # nosec B608 - every interpolation is a counted placeholder list
        counts_params = [
            agent, agent, *_OPEN_RUN_STATUS_VALUES, agent, agent, agent, agent,
            *ids, project, agent,
        ]
        for row in self._conn.execute(counts_sql, counts_params).fetchall():
            summaries[row["session_id"]] = SessionSummary(
                run_count=row["run_count"],
                active_run_count=row["active_run_count"],
                action_count=row["action_count"],
                decision_count=row["decision_count"],
                execution_count=row["execution_count"],
            )

        for row in self._active_run_rows(ids, agent=agent):
            # `replace` rather than a field-by-field rebuild: a later field added
            # to SessionSummary would be silently dropped by the latter.
            summaries[row["session_id"]] = replace(
                summaries[row["session_id"]],
                active_run=ActiveRunSummary(
                    run_id=row["run_id"], status=row["status"],
                    objective=row["objective"], started_at=row["started_at"],
                ),
            )
        return summaries

    def _active_run_rows(self, ids: list[str], *, agent: str) -> list[sqlite3.Row]:
        """The newest open Run per Session, in ONE windowed statement.

        Ordered by the same (normalized ``created_at``, ``run_id``) DESC key as
        :data:`RUN_ORDER`, so "newest" means the same thing here as in the Run
        listing and equal timestamps still resolve deterministically.

        ``runs`` is deliberately NOT aliased: migration 043's index is built on
        ``strftime(..., created_at)`` and SQLite matches expression indexes
        structurally, so the sort expression is spelled exactly as the index
        spells it.
        """
        placeholders = ", ".join("?" * len(ids))
        open_placeholders = ", ".join("?" * len(_OPEN_RUN_STATUS_VALUES))
        normalized = NORMALIZED_INSTANT.format(column="created_at")
        return self._conn.execute(
            f"""SELECT session_id, run_id, status, objective, started_at FROM (
                    SELECT session_id, run_id, status, objective, started_at,
                           ROW_NUMBER() OVER (
                               PARTITION BY session_id
                               ORDER BY {normalized} DESC, run_id DESC
                           ) AS pick
                      FROM runs
                     WHERE session_id IN ({placeholders})
                       AND owner_agent_id = ?
                       AND status IN ({open_placeholders})
                ) WHERE pick = 1""",  # nosec B608 - counted placeholders, fixed names
            (*ids, agent, *_OPEN_RUN_STATUS_VALUES),
        ).fetchall()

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
