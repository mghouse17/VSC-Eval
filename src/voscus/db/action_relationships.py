"""Scoped repository and service for the authoritative Action parentage graph.

``action_relationships`` with ``relationship_type = 'PARENT_OF'`` is the sole
representation of Action parentage. Repository methods perform only
Project-scoped SQL. Membership, multiplicity, cycle, replay, audit, and
transaction rules live in :class:`ActionRelationshipService`.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from typing import Any, Mapping, Protocol, runtime_checkable

from voscus.db.errors import (
    RelationshipConflictError,
    RelationshipCycleError,
    RelationshipMembershipError,
    RelationshipMultiplicityError,
)
from voscus.db.scopes import AgentProjectScope, ProjectScope
from voscus.db.serialization import dumps_json
from voscus.db.store import append_audit_event
from voscus.db.txn import immediate_transaction
from voscus.domain_model.common import new_id

__all__ = [
    "ActionRelationshipRepository",
    "ActionRelationshipService",
    "ActionRelationshipServiceInterface",
    "PARENT_OF",
    "SqliteActionRelationshipRepository",
    "children_of",
    "parents_for",
    "parent_of",
    "record_parent_of",
    "relationship_row",
]

PARENT_OF = "PARENT_OF"


def _canonical_evidence(evidence: Mapping[str, Any] | None) -> str:
    """Return deterministic JSON for storage and replay comparison."""
    return dumps_json(dict(evidence or {}))


@runtime_checkable
class ActionRelationshipRepository(Protocol):
    """Project-scoped persistence operations for the Action graph."""

    def action_membership(
        self, *, scope: ProjectScope, action_id: str,
    ) -> sqlite3.Row | None: ...

    def relationship_for_child(
        self, *, scope: ProjectScope, child_id: str,
    ) -> sqlite3.Row | None: ...

    def would_cycle(
        self, *, scope: ProjectScope, parent_id: str, child_id: str,
    ) -> bool: ...

    def insert_parent_of(  # pylint: disable=too-many-arguments
        self, *, scope: ProjectScope, relationship_id: str, parent_id: str,
        child_id: str, created_by: str, created_at: str, evidence_json: str,
    ) -> None: ...

    def parent_of(self, *, scope: ProjectScope, action_id: str) -> str | None: ...

    def children_of(self, *, scope: ProjectScope, action_id: str) -> list[str]: ...

    def parents_for(
        self, *, scope: ProjectScope, action_ids,
    ) -> dict[str, str | None]: ...


class SqliteActionRelationshipRepository:
    """SQLite implementation with a mandatory Project scope on every query."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def action_membership(
        self, *, scope: ProjectScope, action_id: str,
    ) -> sqlite3.Row | None:
        # A standalone Action is returned so the service can produce the
        # specific standalone error. An Action in another Project is hidden.
        return self._conn.execute(
            """SELECT action_id, project_id, session_id, run_id FROM actions
               WHERE action_id = ? AND (project_id = ? OR project_id IS NULL)""",
            (action_id, scope.project_id),
        ).fetchone()

    def relationship_for_child(
        self, *, scope: ProjectScope, child_id: str,
    ) -> sqlite3.Row | None:
        return self._conn.execute(
            """SELECT relationship_id, from_action_id, created_by, evidence_json
               FROM action_relationships
               WHERE to_action_id = ? AND relationship_type = ? AND project_id = ?""",
            (child_id, PARENT_OF, scope.project_id),
        ).fetchone()

    def would_cycle(
        self, *, scope: ProjectScope, parent_id: str, child_id: str,
    ) -> bool:
        row = self._conn.execute(
            """WITH RECURSIVE ancestors(action_id) AS (
                   SELECT ?
                   UNION
                   SELECT r.from_action_id FROM action_relationships AS r
                   JOIN ancestors AS a ON r.to_action_id = a.action_id
                   WHERE r.relationship_type = ? AND r.project_id = ?
               )
               SELECT 1 FROM ancestors WHERE action_id = ? LIMIT 1""",
            (parent_id, PARENT_OF, scope.project_id, child_id),
        ).fetchone()
        return row is not None

    def insert_parent_of(  # pylint: disable=too-many-arguments
        self, *, scope: ProjectScope, relationship_id: str, parent_id: str,
        child_id: str, created_by: str, created_at: str, evidence_json: str,
    ) -> None:
        self._conn.execute(
            """INSERT INTO action_relationships (
                   relationship_id, project_id, from_action_id, to_action_id,
                   relationship_type, created_by, created_at, evidence_json
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (relationship_id, scope.project_id, parent_id, child_id, PARENT_OF,
             created_by, created_at, evidence_json),
        )

    def parent_of(self, *, scope: ProjectScope, action_id: str) -> str | None:
        row = self._conn.execute(
            """SELECT from_action_id FROM action_relationships
               WHERE to_action_id = ? AND relationship_type = ? AND project_id = ?""",
            (action_id, PARENT_OF, scope.project_id),
        ).fetchone()
        return row["from_action_id"] if row is not None else None

    def children_of(self, *, scope: ProjectScope, action_id: str) -> list[str]:
        return [
            row["to_action_id"] for row in self._conn.execute(
                """SELECT to_action_id FROM action_relationships
                   WHERE from_action_id = ? AND relationship_type = ? AND project_id = ?
                   ORDER BY created_at ASC, relationship_id ASC""",
                (action_id, PARENT_OF, scope.project_id),
            ).fetchall()
        ]

    def parents_for(
        self, *, scope: ProjectScope, action_ids,
    ) -> dict[str, str | None]:
        ids = list(dict.fromkeys(action_ids))
        if not ids:
            return {}
        placeholders = ", ".join("?" * len(ids))
        parents: dict[str, str | None] = {action_id: None for action_id in ids}
        for row in self._conn.execute(
            f"""SELECT to_action_id, from_action_id FROM action_relationships
                 WHERE relationship_type = ? AND project_id = ?
                   AND to_action_id IN ({placeholders})""",  # nosec B608
            (PARENT_OF, scope.project_id, *ids),
        ).fetchall():
            parents[row["to_action_id"]] = row["from_action_id"]
        return parents


@runtime_checkable
class ActionRelationshipServiceInterface(Protocol):
    """Lifecycle and authorization contract for Action relationships."""

    def record_parent_of(
        self, *, scope: AgentProjectScope, parent_id: str, child_id: str,
        evidence: Mapping[str, Any] | None = None,
    ) -> tuple[str, bool]: ...

    def parent_of(self, *, scope: ProjectScope, action_id: str) -> str | None: ...

    def children_of(self, *, scope: ProjectScope, action_id: str) -> list[str]: ...

    def parents_for(
        self, *, scope: ProjectScope, action_ids,
    ) -> dict[str, str | None]: ...


class ActionRelationshipService:
    """Validate and atomically persist Action graph relationships."""

    def __init__(
        self, conn: sqlite3.Connection,
        *, repository: ActionRelationshipRepository | None = None,
    ) -> None:
        self._conn = conn
        self._repository = repository or SqliteActionRelationshipRepository(conn)

    def _require_member(
        self, *, scope: ProjectScope, action_id: str, role: str,
    ) -> None:
        row = self._repository.action_membership(scope=scope, action_id=action_id)
        if row is None:
            raise RelationshipMembershipError(
                f"{role} action {action_id!r} is absent or outside project "
                f"{scope.project_id!r}"
            )
        if row["session_id"] is None:
            raise RelationshipMembershipError(
                f"{role} action {action_id!r} is standalone; only Actions fully linked "
                "into a Project/Session/Run may participate in relationships"
            )

    def record_parent_of(
        self, *, scope: AgentProjectScope, parent_id: str, child_id: str,
        evidence: Mapping[str, Any] | None = None,
    ) -> tuple[str, bool]:
        """Assert parentage with lifecycle checks and audit in one transaction."""
        canonical = _canonical_evidence(evidence)
        with immediate_transaction(self._conn):
            existing = self._repository.relationship_for_child(
                scope=scope, child_id=child_id,
            )
            if existing is not None:
                if existing["from_action_id"] != parent_id:
                    raise RelationshipMultiplicityError(
                        f"action {child_id!r} already has parent "
                        f"{existing['from_action_id']!r}; PARENT_OF permits one parent"
                    )
                if (existing["created_by"], existing["evidence_json"]) != (
                    scope.agent_id, canonical,
                ):
                    raise RelationshipConflictError(
                        f"relationship {existing['relationship_id']!r} already asserts "
                        f"{parent_id!r} -> {child_id!r} with different provenance; "
                        "relationships are immutable and are never silently rewritten"
                    )
                return existing["relationship_id"], False

            if parent_id == child_id:
                raise RelationshipMembershipError(
                    f"action {parent_id!r} cannot be its own parent"
                )
            self._require_member(scope=scope, action_id=parent_id, role="parent")
            self._require_member(scope=scope, action_id=child_id, role="child")
            if self._repository.would_cycle(
                scope=scope, parent_id=parent_id, child_id=child_id,
            ):
                raise RelationshipCycleError(
                    f"PARENT_OF {parent_id!r} -> {child_id!r} would create a cycle"
                )

            relationship_id = new_id()
            self._repository.insert_parent_of(
                scope=scope,
                relationship_id=relationship_id,
                parent_id=parent_id,
                child_id=child_id,
                created_by=scope.agent_id,
                created_at=datetime.now(UTC).isoformat(),
                evidence_json=canonical,
            )
            append_audit_event(
                self._conn, event_type="action_relationship_recorded",
                actor_type="system", actor_id=scope.agent_id,
                action_id=child_id,
                metadata={
                    "relationship_id": relationship_id,
                    "relationship_type": PARENT_OF,
                    "project_id": scope.project_id,
                    "from_action_id": parent_id,
                    "to_action_id": child_id,
                    "created_by": scope.agent_id,
                },
            )
            return relationship_id, True

    def parent_of(self, *, scope: ProjectScope, action_id: str) -> str | None:
        return self._repository.parent_of(scope=scope, action_id=action_id)

    def children_of(self, *, scope: ProjectScope, action_id: str) -> list[str]:
        return self._repository.children_of(scope=scope, action_id=action_id)

    def parents_for(
        self, *, scope: ProjectScope, action_ids,
    ) -> dict[str, str | None]:
        return self._repository.parents_for(scope=scope, action_ids=action_ids)


def record_parent_of(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection,
    *,
    parent_id: str,
    child_id: str,
    project_id: str,
    created_by: str,
    evidence: Mapping[str, Any] | None = None,
) -> tuple[str, bool]:
    """Compatibility façade for the scoped relationship application service."""
    return ActionRelationshipService(conn).record_parent_of(
        scope=AgentProjectScope(project_id=project_id, agent_id=created_by),
        parent_id=parent_id,
        child_id=child_id,
        evidence=evidence,
    )


def parent_of(
    conn: sqlite3.Connection, action_id: str, *, project_id: str,
) -> str | None:
    """Return the Action that caused ``action_id`` inside ``project_id``."""
    return ActionRelationshipService(conn).parent_of(
        scope=ProjectScope(project_id=project_id), action_id=action_id,
    )


def children_of(
    conn: sqlite3.Connection, action_id: str, *, project_id: str,
) -> list[str]:
    """Return children oldest first with relationship id as the tiebreak."""
    return ActionRelationshipService(conn).children_of(
        scope=ProjectScope(project_id=project_id), action_id=action_id,
    )


def parents_for(
    conn: sqlite3.Connection, action_ids, *, project_id: str,
) -> dict[str, str | None]:
    """Return each Action's parent in one Project-scoped query."""
    return ActionRelationshipService(conn).parents_for(
        scope=ProjectScope(project_id=project_id), action_ids=action_ids,
    )


def relationship_row(conn: sqlite3.Connection, relationship_id: str):
    """Return one immutable row by primary key for tests/operator inspection."""
    return conn.execute(
        "SELECT * FROM action_relationships WHERE relationship_id = ?",
        (relationship_id,),
    ).fetchone()
