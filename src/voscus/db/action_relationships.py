"""Action-to-Action relationships — the authoritative parentage graph.

``action_relationships`` with ``relationship_type = 'PARENT_OF'`` is the **sole**
representation of Action parentage. There is deliberately no
``actions.parent_action_id`` and there never will be: the same edge in two
places is two truths with no tiebreaker, and a timeline that read one while a
detail view read the other would disagree about the same Action. See
docs/phase2-scope.md 10.5.

Scope: **PARENT_OF only.** The other six Phase 2 relationship types are their
own chunk. Widening is not free — SQLite cannot alter a table CHECK in place, so
admitting them requires an atomic rebuild of the table.

Enforcement is layered, and each layer catches what the others structurally
cannot:

    repository (here)  authorization, typed errors, duplicate semantics
    foreign keys       the referenced Project and both Actions exist
    CHECK / UNIQUE     no self-parent, no duplicate edge
    partial index      a child has at most one parent
    DB triggers        both Actions belong to that Project; no cycle

The triggers exist because direct SQL can otherwise write a perfectly
valid-looking lie — every FK satisfied and the membership false. The repository
checks are still required: they produce a deterministic domain error before
SQLite raises a bare ``IntegrityError``, which must never reach a route.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from typing import Any, Mapping

from voscus.db.errors import (
    RelationshipConflictError,
    RelationshipCycleError,
    RelationshipMembershipError,
    RelationshipMultiplicityError,
)
from voscus.db.serialization import dumps_json
from voscus.db.store import DatabaseError, append_audit_event
from voscus.db.txn import immediate_transaction
from voscus.domain_model.common import new_id

__all__ = [
    "PARENT_OF",
    "children_of",
    "parents_for",
    "parent_of",
    "record_parent_of",
    "relationship_row",
]

PARENT_OF = "PARENT_OF"


def _canonical_evidence(evidence: Mapping[str, Any] | None) -> str:
    """Canonical JSON for storage AND comparison.

    ``dumps_json`` is deterministic and sort-keyed, so ``{"a":1,"b":2}`` and
    ``{"b":2,"a":1}`` produce the same string. Comparing raw serialized text
    without this would turn key ordering into a false conflict.
    """
    return dumps_json(dict(evidence or {}))


def _action_row(conn: sqlite3.Connection, action_id: str):
    return conn.execute(
        "SELECT action_id, project_id, session_id, run_id FROM actions WHERE action_id = ?",
        (action_id,),
    ).fetchone()


def _require_member(conn: sqlite3.Connection, action_id: str, project_id: str, role: str):
    """An Action may only participate if it is fully linked into this Project.

    Standalone Actions are excluded by construction: they have no Project, so
    there is nothing for the edge to be scoped to. That exclusion is a
    contract, not a side effect of the column being NOT NULL.
    """
    row = _action_row(conn, action_id)
    if row is None:
        raise DatabaseError(f"No action found with action_id {action_id!r}")
    if row["session_id"] is None:
        raise RelationshipMembershipError(
            f"{role} action {action_id!r} is standalone; only Actions fully linked "
            "into a Project/Session/Run may participate in relationships"
        )
    if row["project_id"] != project_id:
        raise RelationshipMembershipError(
            f"{role} action {action_id!r} belongs to project {row['project_id']!r}, "
            f"not {project_id!r}"
        )


def _would_cycle(conn: sqlite3.Connection, *, parent_id: str, child_id: str) -> bool:
    """True when the child is already an ancestor of the parent.

    Walks the PARENT_OF subgraph upward from the proposed parent. Must be called
    inside the writing transaction: a check-then-insert outside one lets two
    concurrent writers each observe an acyclic graph and jointly close a cycle.
    """
    row = conn.execute(
        """WITH RECURSIVE ancestors(action_id) AS (
               SELECT ?
               UNION
               SELECT r.from_action_id FROM action_relationships AS r
               JOIN ancestors AS a ON r.to_action_id = a.action_id
               WHERE r.relationship_type = ?
           )
           SELECT 1 FROM ancestors WHERE action_id = ? LIMIT 1""",
        (parent_id, PARENT_OF, child_id),
    ).fetchone()
    return row is not None


def record_parent_of(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection,
    *,
    parent_id: str,
    child_id: str,
    project_id: str,
    created_by: str,
    evidence: Mapping[str, Any] | None = None,
) -> tuple[str, bool]:
    """Assert that ``parent_id`` caused ``child_id``. Returns (relationship_id, created).

    Parameters are ``parent_id``/``child_id`` rather than ``parent_action_id``
    so the forbidden column name never appears in the codebase and a grep for it
    stays a clean signal.

    Duplicate semantics are deterministic and deliberately not "any repeat is a
    replay" — the row carries more assertion than the edge itself:

    * identical edge, ``created_by`` and canonical evidence -> idempotent
      replay: the existing relationship is returned, nothing is inserted, and
      **no second audit event** is appended;
    * same child, different parent -> :class:`RelationshipMultiplicityError`;
    * same edge, different ``created_by`` or evidence ->
      :class:`RelationshipConflictError`, with the stored row untouched.

    ``created_at`` is server-generated and excluded from replay equality.

    The INSERT and its ``action_relationship_recorded`` audit event share one
    transaction. Unlike hierarchy linkage — which is always committed alongside
    ``action_recorded`` and therefore needs no event of its own — a causal edge
    can be asserted long after both Actions exist, so it has no position in the
    canonical ordering unless it takes one here.
    """
    canonical = _canonical_evidence(evidence)
    with immediate_transaction(conn):
        existing = conn.execute(
            """SELECT relationship_id, from_action_id, created_by, evidence_json
               FROM action_relationships
               WHERE to_action_id = ? AND relationship_type = ?""",
            (child_id, PARENT_OF),
        ).fetchone()
        if existing is not None:
            if existing["from_action_id"] != parent_id:
                raise RelationshipMultiplicityError(
                    f"action {child_id!r} already has parent "
                    f"{existing['from_action_id']!r}; PARENT_OF permits one parent"
                )
            if (existing["created_by"], existing["evidence_json"]) != (created_by, canonical):
                raise RelationshipConflictError(
                    f"relationship {existing['relationship_id']!r} already asserts "
                    f"{parent_id!r} -> {child_id!r} with different provenance; "
                    "relationships are immutable and are never silently rewritten"
                )
            return existing["relationship_id"], False  # idempotent replay

        if parent_id == child_id:
            raise RelationshipMembershipError(
                f"action {parent_id!r} cannot be its own parent"
            )
        _require_member(conn, parent_id, project_id, "parent")
        _require_member(conn, child_id, project_id, "child")
        if _would_cycle(conn, parent_id=parent_id, child_id=child_id):
            raise RelationshipCycleError(
                f"PARENT_OF {parent_id!r} -> {child_id!r} would create a cycle"
            )

        relationship_id = new_id()
        conn.execute(
            """INSERT INTO action_relationships (
                   relationship_id, project_id, from_action_id, to_action_id,
                   relationship_type, created_by, created_at, evidence_json
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (relationship_id, project_id, parent_id, child_id, PARENT_OF,
             created_by, datetime.now(UTC).isoformat(), canonical),
        )
        append_audit_event(
            conn, event_type="action_relationship_recorded",
            actor_type="system", actor_id=created_by,
            action_id=child_id,
            metadata={
                "relationship_id": relationship_id,
                "relationship_type": PARENT_OF,
                "project_id": project_id,
                "from_action_id": parent_id,
                "to_action_id": child_id,
                "created_by": created_by,
            },
        )
        return relationship_id, True


def parent_of(
    conn: sqlite3.Connection, action_id: str, *, project_id: str,
) -> str | None:
    """The Action that caused ``action_id`` within ``project_id``, or None.

    Reads the edge table — the only place the answer exists. Any future
    denormalized pointer would be a rebuildable cache, never consulted here.

    ``project_id`` is REQUIRED. Migration 035's triggers already guarantee both
    endpoints of an edge belong to the edge's Project, so an unscoped read would
    return the right answer today — and would be one schema relaxation away from
    leaking across Projects, with nothing in the signature to say the caller ever
    considered it. The scope is explicit so the guarantee is the query's, not the
    trigger's alone.
    """
    row = conn.execute(
        """SELECT from_action_id FROM action_relationships
           WHERE to_action_id = ? AND relationship_type = ? AND project_id = ?""",
        (action_id, PARENT_OF, project_id),
    ).fetchone()
    return row["from_action_id"] if row is not None else None


def children_of(
    conn: sqlite3.Connection, action_id: str, *, project_id: str,
) -> list[str]:
    """Actions caused by ``action_id``, oldest first with a stable tiebreak.

    Project-scoped for the reason given in :func:`parent_of`.
    """
    return [
        row["to_action_id"] for row in conn.execute(
            """SELECT to_action_id FROM action_relationships
               WHERE from_action_id = ? AND relationship_type = ? AND project_id = ?
               ORDER BY created_at ASC, relationship_id ASC""",
            (action_id, PARENT_OF, project_id),
        ).fetchall()
    ]


def parents_for(
    conn: sqlite3.Connection, action_ids, *, project_id: str,
) -> dict[str, str | None]:
    """The parent of each Action, for MANY Actions, in ONE query.

    The batched form a list read needs. Calling :func:`parent_of` per row is the
    N+1 this exists to prevent, and on a timeline-shaped read it is the dominant
    cost.

    Every requested id appears in the result, mapping to ``None`` when it has no
    parent — a root Action is the common case, and the caller should not have to
    distinguish "absent from the mapping" from "has no parent".

    ``PARENT_OF`` permits at most one parent per child (enforced by the
    ``uq_action_relationship_parent`` partial unique index), so the mapping is
    well defined rather than arbitrary.
    """
    ids = list(dict.fromkeys(action_ids))
    if not ids:
        return {}
    placeholders = ", ".join("?" * len(ids))
    parents: dict[str, str | None] = {action_id: None for action_id in ids}
    for row in conn.execute(
        f"""SELECT to_action_id, from_action_id FROM action_relationships
             WHERE relationship_type = ? AND project_id = ?
               AND to_action_id IN ({placeholders})""",  # nosec B608 - placeholders only
        (PARENT_OF, project_id, *ids),
    ).fetchall():
        parents[row["to_action_id"]] = row["from_action_id"]
    return parents


def relationship_row(conn: sqlite3.Connection, relationship_id: str):
    """The immutable relationship row, for tests and operator inspection."""
    return conn.execute(
        "SELECT * FROM action_relationships WHERE relationship_id = ?",
        (relationship_id,),
    ).fetchone()
