"""Explicit Project provisioning and the single Project-key resolution path.

Phase 2 separates two things Phase 1 conflated (docs/phase2-scope.md §10.6)::

    project_key  ──resolution──▶  project_id

``project_key``
    A caller-facing lookup key, historically called ``project_scope`` and
    carried by the misleadingly named ``X-Voscus-Project-ID`` header. It is
    **not** an authorization subject and **not** a foreign-key identity.

``project_id``
    The immutable Voscus-generated Project identity: the sole foreign-key
    target and **the sole authorization subject**.

Two authorization dimensions, deliberately kept apart:

* **Agent-facing** reads require *both* a resolved ``project_id`` *and* agent
  ownership. They live on :class:`~voscus.db.lifecycle_service.SessionRunLifecycleService`.
* **Operator-facing** reads are **deployment-scoped** (design decision D8):
  Phase 2 is single-tenant-per-deployment, so an authenticated operator may
  read any Project in the deployment. ``project_id`` scopes the *resource
  being queried*, never the operator's authority. There is no operator→Project
  grant, and none must be introduced here as an undocumented third dimension.

That split is **structural, not conventional**: operator reads live on a
separate :class:`ProjectOperatorReads` class. There is no ``include_all_agents``
flag and no method accepting ``owner_agent_id=None``, so an agent-scoped query
cannot be widened into a Project-wide one by passing a different argument.

Every method takes its authorization scope as an explicit keyword argument.
No ambient, global, thread-local, or request-scoped ownership state is read
anywhere in this module — that is what allows a future tenant dimension to be
threaded through without rewriting each query.
"""

# pylint: disable=too-many-lines

from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any, Mapping, Protocol, runtime_checkable

from voscus.db import domain_store
from voscus.db.listing import (
    NORMALIZED_INSTANT,
    ActionQuery,
    OrderSpec,
    ProjectQuery,
    RunQuery,
    SessionQuery,
    assert_sortable,
)
from voscus.db.serialization import dumps_json
from voscus.db.scopes import OperatorContext, OperatorProjectScope
from voscus.db.store import append_audit_event
from voscus.db.txn import immediate_transaction
from voscus.domain_model.enums import ProjectStatus
from voscus.domain_model.lifecycle_transitions import validate_project_transition
from voscus.domain_model.project import Project
from voscus.projection.actions import action_read_models

__all__ = [
    "OperatorProjectReadRepository",
    "ProjectConflictError",
    "ProjectCounts",
    "ProjectNotFoundError",
    "ProjectOperatorReads",
    "ProjectOperatorService",
    "ProjectOperatorServiceInterface",
    "ProjectService",
    "ProjectServiceInterface",
    "SqliteOperatorProjectRepository",
]


class ProjectConflictError(RuntimeError):
    """An idempotency key was reused for materially different intent, or a
    project_key is already bound to a different Project."""


class ProjectNotFoundError(RuntimeError):
    """The Project is absent, or the key does not resolve for this agent.

    Agent-facing callers must render this as a **non-disclosing 404** that
    does not distinguish "no such key" from "key exists, no grant". Operator
    callers may render it as a named ``project_not_found`` — operators hold
    deployment-wide authority, so Project existence is not a secret from them.
    """


@dataclass(frozen=True, slots=True)
class ProjectCounts:
    """Reconstructible child-row counts for one Project."""

    sessions: int
    runs: int
    actions: int


@runtime_checkable
class ProjectServiceInterface(Protocol):
    """Write-side and key-resolution contract consumed by application services."""

    def create_project(  # pylint: disable=too-many-arguments
        self, *, project_key: str, name: str, owner: str,
        description: str | None = None, metadata: Mapping[str, Any] | None = None,
        grant_agent_ids: tuple[str, ...] = (), operation_key: str,
    ) -> tuple[Project, bool]: ...

    def update_project(
        self, *, project_id: str, fields: Mapping[str, Any], actor_id: str,
    ) -> tuple[Project, bool]: ...

    def archive_project(
        self, *, project_id: str, actor_id: str,
    ) -> tuple[Project, bool]: ...

    def grant_agent(
        self, *, project_id: str, agent_id: str, project_key: str, actor_id: str,
    ) -> None: ...

    def resolve_key_for_agent(self, *, project_key: str, agent_id: str) -> str: ...


@runtime_checkable
class OperatorProjectReadRepository(Protocol):
    """Persistence contract whose every operation carries operator scope."""

    def get_project(self, *, scope: OperatorProjectScope) -> Project: ...

    def list_projects(
        self, *, operator: OperatorContext, limit: int = 50, offset: int = 0,
    ) -> list[Project]: ...

    def project_keys_for(
        self, *, operator: OperatorContext, project_ids,
    ) -> dict[str, list[str]]: ...

    def project_counts_for(
        self, *, operator: OperatorContext, project_ids,
    ) -> dict[str, ProjectCounts]: ...

    def project_keys(self, *, scope: OperatorProjectScope) -> list[str]: ...

    def list_projects_page(
        self, *, operator: OperatorContext, query: ProjectQuery, cursor=None,
    ) -> tuple[list[Project], tuple[str, str] | None]: ...

    def list_sessions_page(
        self, *, scope: OperatorProjectScope, query: SessionQuery, cursor=None,
    ) -> tuple[list[sqlite3.Row], tuple[str, str] | None]: ...

    def list_runs_page(
        self, *, scope: OperatorProjectScope, query: RunQuery, cursor=None,
    ) -> tuple[list[sqlite3.Row], tuple[str, str] | None]: ...

    def list_actions_page(
        self, *, scope: OperatorProjectScope, query: ActionQuery, cursor=None,
    ): ...

    def get_session_row(
        self, *, scope: OperatorProjectScope, session_id: str,
    ) -> sqlite3.Row: ...

    def get_run_row(
        self, *, scope: OperatorProjectScope, run_id: str,
    ) -> sqlite3.Row: ...

    def list_sessions_for_project(
        self, *, scope: OperatorProjectScope, limit: int = 50, offset: int = 0,
    ) -> list[sqlite3.Row]: ...


@runtime_checkable
class ProjectOperatorServiceInterface(Protocol):
    """Operator/UI read contract after authentication has produced a context."""

    def get_project(self, *, project_id: str) -> Project: ...

    def list_projects(self, *, limit: int = 50, offset: int = 0) -> list[Project]: ...

    def project_keys_for(self, *, project_ids) -> dict[str, list[str]]: ...

    def project_counts_for(self, *, project_ids) -> dict[str, ProjectCounts]: ...

    def project_keys(self, *, project_id: str) -> list[str]: ...

    def list_projects_page(
        self, *, query: ProjectQuery, cursor=None,
    ) -> tuple[list[Project], tuple[str, str] | None]: ...

    def list_sessions_page(
        self, *, project_id: str, query: SessionQuery, cursor=None,
    ) -> tuple[list[sqlite3.Row], tuple[str, str] | None]: ...

    def list_runs_page(
        self, *, project_id: str, query: RunQuery, cursor=None,
    ) -> tuple[list[sqlite3.Row], tuple[str, str] | None]: ...

    def list_actions_page(
        self, *, project_id: str, query: ActionQuery, cursor=None,
    ): ...

    def get_session_row(
        self, *, project_id: str, session_id: str,
    ) -> sqlite3.Row: ...

    def get_run_row(self, *, project_id: str, run_id: str) -> sqlite3.Row: ...

    def list_sessions_for_project(
        self, *, project_id: str, limit: int = 50, offset: int = 0,
    ) -> list[sqlite3.Row]: ...


def _fingerprint(kind: str, payload: Mapping[str, Any]) -> str:
    canonical = dumps_json({"kind": kind, **dict(payload)})
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


# The only Project fields a mutation may touch, mapped to their columns. A fixed
# mapping rather than a caller-supplied column name: nothing untrusted is ever
# interpolated into the UPDATE, the same discipline
# ``domain_store._UPDATABLE_EXECUTION_COLUMNS`` already applies.
#
# Everything absent here is immutable identity (project_id, schema_version,
# created_at, created_by), lifecycle state reached only through
# :meth:`ProjectService.archive_project`, or a column Phase 2 exposes no reader
# for (settings, default_policy_id, default_policy_version) -- unexposed rather
# than declared mutable, which is the narrower claim.
_MUTABLE_PROJECT_COLUMNS: Mapping[str, str] = MappingProxyType({
    "name": "name",
    "description": "description",
    "metadata": "metadata_json",
})


class ProjectService:
    """Sole writer for Projects, Project keys, and agent grants.

    Also the **only** Project-key resolution repository. Migration 038's
    read-only ``resolved_project_grants`` view is the canonical relational
    projection used by lifecycle and recovery consumers.
    ``LifecycleService._project_id`` — the historical get-or-create helper —
    is removed in favour of
    :meth:`resolve_key_for_agent` so that one name covers resolution and one
    covers provisioning, and neither silently does the other's job.
    """

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    # -- provisioning (operator-authorized) --------------------------------

    def create_project(  # pylint: disable=too-many-arguments
        self, *, project_key: str, name: str, owner: str,
        description: str | None = None,
        metadata: Mapping[str, Any] | None = None,
        grant_agent_ids: tuple[str, ...] = (),
        operation_key: str,
    ) -> tuple[Project, bool]:
        """Create a Project and bind ``project_key`` to it.

        Returns ``(project, created)``. Replaying the same ``operation_key``
        with the same intent returns the stored Project with ``created=False``;
        reusing it for different intent raises :class:`ProjectConflictError`.

        ``grant_agent_ids`` are the agents permitted to resolve this key.
        Granting is separate from creation on purpose: a Project with no grants
        is legal and simply unreachable by any agent.
        """
        fingerprint = _fingerprint("create_project", {
            "project_key": project_key, "name": name, "owner": owner,
            "description": description, "metadata": dict(metadata or {}),
            "grant_agent_ids": sorted(grant_agent_ids),
        })
        with immediate_transaction(self._conn):
            replay = self._conn.execute(
                """SELECT project_id, create_fingerprint FROM project_keys
                   WHERE create_idempotency_key = ?""",
                (operation_key,),
            ).fetchone()
            if replay is not None:
                if replay["create_fingerprint"] != fingerprint:
                    raise ProjectConflictError("project operation key conflict")
                project = domain_store.load_project(self._conn, replay["project_id"])
                assert project is not None
                return project, False

            # A key is bound to exactly one Project (project_keys PRIMARY KEY).
            # Rebinding it would silently redirect every caller already sending
            # it, so it is refused rather than updated.
            if self._conn.execute(
                "SELECT 1 FROM project_keys WHERE project_key = ?", (project_key,),
            ).fetchone() is not None:
                raise ProjectConflictError("project key already bound")

            project = Project(
                name=name, description=description, created_by=owner,
                metadata=dict(metadata or {}),
            )
            domain_store.insert_project(self._conn, project)
            self._conn.execute(
                """INSERT INTO project_keys (
                       project_key, project_id, created_by, created_at,
                       create_idempotency_key, create_fingerprint
                   ) VALUES (?, ?, ?, ?, ?, ?)""",
                (project_key, project.project_id, owner, _now_iso(),
                 operation_key, fingerprint),
            )
            append_audit_event(
                self._conn, event_type="project_created",
                actor_type="admin", actor_id=owner,
                metadata={
                    "project_id": project.project_id, "project_key": project_key,
                    "name": name,
                },
            )
            for agent_id in grant_agent_ids:
                self._insert_grant(
                    project_id=project.project_id, agent_id=agent_id,
                    project_key=project_key, actor_id=owner,
                )
            return project, True

    # -- lifecycle mutation (operator-authorized) --------------------------

    def update_project(
        self, *, project_id: str, fields: Mapping[str, Any], actor_id: str,
    ) -> tuple[Project, bool]:
        """Update descriptive Project metadata. Returns ``(project, changed)``.

        Only keys present in ``fields`` are considered, so omitting one leaves it
        alone while passing ``description=None`` clears it. Anything outside
        :data:`_MUTABLE_PROJECT_COLUMNS` -- identity, ``status``, or an unexposed
        column -- raises :class:`ValueError` rather than being silently dropped.

        **A no-op update emits no event.** When every supplied field already
        holds the value requested this returns ``changed=False`` having written
        nothing: neither the row nor the audit log. That is what makes a repeated
        identical PATCH safe without an idempotency ledger behind it -- the
        operation is state-convergent, so there is no duplicate to guard against
        and a second ``project_updated`` event would record a mutation that never
        happened.

        Archived Projects still accept descriptive updates. Archiving is
        retention, not a freeze: correcting a name on closed history is
        legitimate, and the lifecycle state itself is protected separately by
        :meth:`archive_project` and migration 039's forward-only trigger.
        """
        unknown = sorted(set(fields) - set(_MUTABLE_PROJECT_COLUMNS))
        if unknown:
            raise ValueError(f"Project field(s) are not mutable: {', '.join(unknown)}")
        with immediate_transaction(self._conn):
            project = domain_store.load_project(self._conn, project_id)
            if project is None:
                raise ProjectNotFoundError("project not found")

            current: dict[str, Any] = {
                "name": project.name,
                "description": project.description,
                "metadata": dict(project.metadata),
            }
            changed = sorted(
                name for name, value in fields.items() if current[name] != value
            )
            if not changed:
                return project, False

            # Rebuilt through the domain model rather than written column-wise,
            # so a PATCH cannot persist a value the Project dataclass would
            # reject on the way back in.
            updated = Project(
                project_id=project.project_id,
                name=fields.get("name", project.name),
                description=fields.get("description", project.description),
                status=project.status,
                default_policy_id=project.default_policy_id,
                default_policy_version=project.default_policy_version,
                settings=dict(project.settings),
                metadata=fields.get("metadata", dict(project.metadata)),
                created_at=project.created_at,
                updated_at=datetime.now(UTC),
                created_by=project.created_by,
            )
            assignments = ", ".join(
                f"{_MUTABLE_PROJECT_COLUMNS[name]} = ?" for name in changed
            )
            values: list[Any] = []
            for name in changed:
                value = getattr(updated, name)
                values.append(dumps_json(dict(value)) if name == "metadata" else value)
            self._conn.execute(
                f"""UPDATE projects SET {assignments}, updated_at = ?
                    WHERE project_id = ?""",  # nosec B608 - names from a fixed mapping
                (*values, updated.updated_at.isoformat(), project_id),
            )
            append_audit_event(
                self._conn, event_type="project_updated",
                actor_type="admin", actor_id=actor_id,
                # Field NAMES, never their values: audit is canonical ordering
                # evidence and the row itself already holds the new state.
                metadata={"project_id": project_id, "changed_fields": changed},
            )
            return updated, True

    def archive_project(self, *, project_id: str, actor_id: str) -> tuple[Project, bool]:
        """Archive a Project. Returns ``(project, changed)``.

        **Archiving is not deletion.** No Session, Run, Action, Decision,
        approval, execution or audit row is touched; every one stays readable
        through its existing authorized path. The single effect is that
        ``SessionRunLifecycleService.start_session`` refuses to create a NEW
        Session under it. Sessions already open keep their own lifecycle -- this
        deliberately does not cascade, which would be orchestration rather than a
        lifecycle mutation.

        Idempotent: archiving an already-archived Project returns
        ``changed=False`` and emits no second event. That branch runs BEFORE
        transition validation, because the matrix has no ``archived -> archived``
        edge -- a strict matrix and an idempotent replay are different questions
        and are answered in that order.
        """
        with immediate_transaction(self._conn):
            project = domain_store.load_project(self._conn, project_id)
            if project is None:
                raise ProjectNotFoundError("project not found")
            if project.status is ProjectStatus.ARCHIVED:
                return project, False
            validate_project_transition(project.status, ProjectStatus.ARCHIVED)

            # The status predicate is repeated in the UPDATE itself rather than
            # merely proven by the load above: relying on an earlier statement
            # makes correctness positional, and a concurrent archive must lose
            # here rather than append a second event.
            updated = self._conn.execute(
                """UPDATE projects SET status = ?, updated_at = ?
                   WHERE project_id = ? AND status = ?""",
                (
                    ProjectStatus.ARCHIVED.value, _now_iso(), project_id,
                    ProjectStatus.ACTIVE.value,
                ),
            )
            if updated.rowcount != 1:
                raise ProjectConflictError("project state changed")
            append_audit_event(
                self._conn, event_type="project_archived",
                actor_type="admin", actor_id=actor_id,
                metadata={
                    "project_id": project_id,
                    "old_status": ProjectStatus.ACTIVE.value,
                    "new_status": ProjectStatus.ARCHIVED.value,
                },
            )
            stored = domain_store.load_project(self._conn, project_id)
            assert stored is not None
            return stored, True

    def grant_agent(
        self, *, project_id: str, agent_id: str, project_key: str, actor_id: str,
    ) -> None:
        """Permit ``agent_id`` to resolve ``project_key`` to ``project_id``.

        Idempotent: re-granting the same triple is a no-op. Granting a
        *different* Project under a key the agent already holds is refused —
        that would silently move an agent's records between Projects.
        """
        with immediate_transaction(self._conn):
            if domain_store.load_project(self._conn, project_id) is None:
                raise ProjectNotFoundError("project not found")
            binding = self._conn.execute(
                "SELECT project_id FROM project_keys WHERE project_key = ?",
                (project_key,),
            ).fetchone()
            if binding is None:
                raise ProjectNotFoundError("project key not found")
            if binding["project_id"] != project_id:
                raise ProjectConflictError("project key is bound to another project")
            existing = self._conn.execute(
                """SELECT project_id FROM api_project_scopes
                   WHERE agent_id = ? AND project_scope = ?""",
                (agent_id, project_key),
            ).fetchone()
            if existing is not None:
                if existing["project_id"] != project_id:
                    raise ProjectConflictError(
                        "agent already holds this project key for another project"
                    )
                return
            self._insert_grant(
                project_id=project_id, agent_id=agent_id,
                project_key=project_key, actor_id=actor_id,
            )

    # -- resolution (agent-facing) -----------------------------------------

    def resolve_key_for_agent(self, *, project_key: str, agent_id: str) -> str:
        """Resolve a caller-supplied key to the durable ``project_id``.

        **The only Project-key resolution path in the system.** Requires both
        that the key is bound and that this agent holds a grant for it; either
        miss raises the same :class:`ProjectNotFoundError`, so an agent cannot
        distinguish "no such Project" from "Project exists, not yours".

        Never creates anything. An unknown key is an error, not an invitation
        to provision — that is the whole point of the Phase 2 contract.
        """
        row = self._conn.execute(
            """SELECT project_id FROM resolved_project_grants
               WHERE project_key = ? AND agent_id = ?""",
            (project_key, agent_id),
        ).fetchone()
        if row is None:
            raise ProjectNotFoundError("project not found")
        return row["project_id"]

    # -- internals ---------------------------------------------------------

    def _insert_grant(
        self, *, project_id: str, agent_id: str, project_key: str, actor_id: str,
    ) -> None:
        """Caller owns the transaction."""
        self._conn.execute(
            """INSERT INTO api_project_scopes (agent_id, project_scope, project_id)
               VALUES (?, ?, ?)""",
            (agent_id, project_key, project_id),
        )
        append_audit_event(
            self._conn, event_type="project_grant_added",
            actor_type="admin", actor_id=actor_id,
            metadata={
                "project_id": project_id, "project_key": project_key,
                "agent_id": agent_id,
            },
        )


class SqliteOperatorProjectRepository:
    """SQLite queries for deployment-scoped, authenticated operator reads.

    Structurally separate from the agent path (design decision D4): **no method
    here accepts an agent identifier**, so an agent-scoped query cannot be
    turned into a Project-wide one by passing ``None`` or flipping a flag, and
    the reverse widening is equally impossible.

    Authority is deployment-wide (D8). ``project_id`` selects the resource, not
    the caller's permission — per-Project operator grants and RBAC are deferred
    with multi-tenancy. Callers must already have passed operator
    authentication; this class performs no credential check of its own.
    """

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def get_project(self, *, scope: OperatorProjectScope) -> Project:
        project_id = scope.project_id
        project = domain_store.load_project(self._conn, project_id)
        if project is None:
            raise ProjectNotFoundError("project not found")
        return project

    def list_projects(
        self, *, operator: OperatorContext, limit: int = 50, offset: int = 0,
    ) -> list[Project]:
        """Every Project in the deployment, oldest first.

        Ordering is ``(created_at, project_id)`` so equal timestamps still sort
        deterministically — a stable page boundary, not an incidental one.

        The sort key goes through the shared normalization rather than comparing
        the raw column. Stored timestamps are two shapes, and text order puts a
        space-separated 14:00 *before* an ISO 13:00; it also made this offset
        read disagree with the cursor read within a millisecond, so a caller
        switching pagination modes could see two rows swap. One expression now
        serves both.

        **One statement, whatever the page size.** This selected ids and then
        called ``load_project`` per id, so a 50-item page cost 51 queries before
        the route had even started fetching keys. Selecting the full rows and
        mapping them in Python is the same result at a fixed cost.
        """
        if not isinstance(operator, OperatorContext):
            raise TypeError("operator must be an OperatorContext")
        rows = self._conn.execute(
            f"""SELECT * FROM projects INDEXED BY idx_projects_created
                {self.PROJECT_ORDER.order_by()} LIMIT ? OFFSET ?""",  # nosec B608
            (limit, offset),
        ).fetchall()
        return [domain_store.project_from_row(row) for row in rows]

    def project_keys_for(
        self, *, operator: OperatorContext, project_ids,
    ) -> dict[str, list[str]]:
        """Every key resolving to each of ``project_ids``, in ONE query.

        The batched counterpart to :meth:`project_keys`. A caller listing a page
        would otherwise ask per Project, which is the second half of the N+1 the
        list read used to carry.

        Every requested id appears in the result, mapping to an empty list when
        it has no keys -- a Project with none is legal (it is simply unreachable
        by any agent), and the caller should not have to distinguish "absent from
        the mapping" from "has no keys".
        """
        if not isinstance(operator, OperatorContext):
            raise TypeError("operator must be an OperatorContext")
        ids = list(dict.fromkeys(project_ids))
        if not ids:
            return {}
        placeholders = ", ".join("?" * len(ids))
        keys: dict[str, list[str]] = {project_id: [] for project_id in ids}
        for row in self._conn.execute(
            f"""SELECT project_id, project_key FROM project_keys
                WHERE project_id IN ({placeholders})
                ORDER BY project_key ASC""",  # nosec B608 - placeholders only
            ids,
        ).fetchall():
            keys[row["project_id"]].append(row["project_key"])
        return keys

    def project_counts_for(
        self, *, operator: OperatorContext, project_ids,
    ) -> dict[str, ProjectCounts]:
        """Count Sessions, Runs and linked Actions for each requested Project.

        This is one statement regardless of page size.  Correlated subqueries
        let SQLite perform one covering-index lookup per child type and Project,
        without multiplying the three child relations together.
        """
        if not isinstance(operator, OperatorContext):
            raise TypeError("operator must be an OperatorContext")
        ids = list(dict.fromkeys(project_ids))
        if not ids:
            return {}
        placeholders = ", ".join("?" * len(ids))
        counts = {project_id: ProjectCounts(0, 0, 0) for project_id in ids}
        rows = self._conn.execute(
            f"""SELECT p.project_id,
                       (SELECT COUNT(*) FROM sessions AS s
                         WHERE s.project_id = p.project_id) AS session_count,
                       (SELECT COUNT(*) FROM runs AS r
                         WHERE r.project_id = p.project_id) AS run_count,
                       (SELECT COUNT(*) FROM actions AS a
                         WHERE a.project_id = p.project_id) AS action_count
                  FROM projects AS p
                 WHERE p.project_id IN ({placeholders})""",  # nosec B608
            ids,
        ).fetchall()
        for row in rows:
            counts[row["project_id"]] = ProjectCounts(
                sessions=row["session_count"],
                runs=row["run_count"],
                actions=row["action_count"],
            )
        return counts

    def project_keys(self, *, scope: OperatorProjectScope) -> list[str]:
        """Every key resolving to this Project.

        A Project may carry several keys (D7); this is the read side of that
        asymmetry.
        """
        project_id = scope.project_id
        return [
            row["project_key"] for row in self._conn.execute(
                "SELECT project_key FROM project_keys WHERE project_id = ? "
                "ORDER BY project_key ASC",
                (project_id,),
            ).fetchall()
        ]

    # -- cursor-mode reads --------------------------------------------------
    #
    # Ordering matches the offset-mode reads above EXACTLY -- both ASC on
    # (sort key, id). An endpoint must not silently change the order a caller
    # sees when they switch from `offset` to `cursor`; the two modes are two ways
    # of walking one sequence, not two sequences.

    PROJECT_ORDER = OrderSpec("created_at", "project_id", descending=False)
    SESSION_ORDER = OrderSpec("started_at", "session_id", descending=False)

    def list_projects_page(
        self, *, operator: OperatorContext, query: ProjectQuery, cursor=None,
    ) -> tuple[list[Project], tuple[str, str] | None]:
        """One keyset page of Projects, oldest first.

        Returns ``(projects, next_position)`` where ``next_position`` is the
        ``(sort_value, project_id)`` pair for the following page, or ``None`` at
        the end. The caller signs it into a token; this layer never mints one,
        because a cursor's binding depends on the *scope the caller was
        authorized for*, which is not a repository concern.
        """
        if not isinstance(operator, OperatorContext):
            raise TypeError("operator must be an OperatorContext")
        order = self.PROJECT_ORDER
        clauses: list[Any] = []
        params: list[Any] = []
        if query.status is not None:
            clauses.append("status = ?")
            params.append(query.status)
        range_clauses, range_params = query.created.clauses(order.normalized_sort)
        clauses.extend(range_clauses)
        params.extend(range_params)
        if cursor is not None:
            keyset, keyset_params = order.keyset_clause(cursor)
            clauses.append(keyset)
            params.extend(keyset_params)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self._conn.execute(
            f"""SELECT *, {order.normalized_sort} AS _sort_value
                  FROM projects INDEXED BY idx_projects_created
                {where} {order.order_by()} LIMIT ?""",  # nosec B608 - fixed names
            (*params, query.limit + 1),
        ).fetchall()
        rows, nxt = self._paginate(rows, query.limit, "project_id")
        return [domain_store.project_from_row(row) for row in rows], nxt

    def list_sessions_page(
        self, *, scope: OperatorProjectScope, query: SessionQuery, cursor=None,
    ) -> tuple[list[sqlite3.Row], tuple[str, str] | None]:
        """One keyset page of Sessions in this Project, **across every agent**.

        ``project_id`` is required and always applied. ``query.agent_id`` NARROWS
        this operator read to one agent; it is not how an agent scopes its own
        read, and passing ``None`` widens nothing that was not already
        Project-wide by design.
        """
        project_id = scope.project_id
        order = self.SESSION_ORDER
        clauses = ["project_id = ?"]
        params: list[Any] = [project_id]
        if query.agent_id is not None:
            clauses.append("owner_agent_id = ?")
            params.append(query.agent_id)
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
            f"""SELECT session_id, project_id, owner_agent_id, status,
                       started_at, ended_at, summary,
                       {order.normalized_sort} AS _sort_value
                  FROM sessions
                 WHERE {' AND '.join(clauses)}
                 {order.order_by()} LIMIT ?""",  # nosec B608 - fixed names
            (*params, query.limit + 1),
        ).fetchall()
        return self._paginate(rows, query.limit, "session_id")

    RUN_ORDER = OrderSpec("created_at", "run_id", descending=True)

    def list_runs_page(
        self, *, scope: OperatorProjectScope, query: RunQuery, cursor=None,
    ) -> tuple[list[sqlite3.Row], tuple[str, str] | None]:
        """One keyset page of Runs in this Project, **across every agent**.

        ``query.session_id`` optionally narrows to one Session. Ordered by
        ``created_at`` for the same reason the agent path is: ``started_at`` is
        NULLABLE for legacy PENDING Runs, and a NULL sort value is excluded by
        the keyset predicate, making those Runs unreachable after page one.
        """
        project_id = scope.project_id
        order = self.RUN_ORDER
        clauses = ["project_id = ?"]
        params: list[Any] = [project_id]
        if query.session_id is not None:
            clauses.append("session_id = ?")
            params.append(query.session_id)
        if query.agent_id is not None:
            clauses.append("owner_agent_id = ?")
            params.append(query.agent_id)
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
        return self._paginate(rows, query.limit, "run_id")

    ACTION_ORDER = OrderSpec("created_at", "action_id", descending=True)

    def _action_clauses(self, query, *, extra, params):
        """Filter clauses shared by both Action listings.

        The Decision filters are an EXISTS subquery, never a join: an Action has
        one or more Decisions, so joining would duplicate the driving row and
        destroy the tiebreak's uniqueness -- which is what makes the page order
        total.
        """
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

    def list_actions_page(
        self, *, scope: OperatorProjectScope, query: ActionQuery, cursor=None,
    ):
        """Actions in this Project **across every agent**, newest first.

        ``query.agent_id`` NARROWS this read; it is not the authorization, and
        omitting it widens nothing that was not already Project-wide by design.
        """
        project_id = scope.project_id
        order = self.ACTION_ORDER
        params: list[Any] = [project_id]
        extra = ["a.project_id = ?"]
        if query.agent_id is not None:
            extra.append("a.agent_id = ?")
            params.append(query.agent_id)
        clauses = self._action_clauses(query, extra=extra, params=params)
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
        rows, nxt = self._paginate(rows, query.limit, "action_id")
        return action_read_models(self._conn, rows, project_id=project_id), nxt

    def get_session_row(
        self, *, scope: OperatorProjectScope, session_id: str,
    ) -> sqlite3.Row:
        """One Session in this Project, whichever agent owns it.

        ``project_id`` is required and applied, so this cannot read across
        Projects. It takes **no agent argument at all** -- that is what makes the
        operator/agent split structural rather than a convention (D4).
        """
        project_id = scope.project_id
        row = self._conn.execute(
            "SELECT * FROM sessions WHERE session_id = ? AND project_id = ?",
            (session_id, project_id),
        ).fetchone()
        if row is None:
            raise ProjectNotFoundError("session not found")
        return row

    def get_run_row(
        self, *, scope: OperatorProjectScope, run_id: str,
    ) -> sqlite3.Row:
        """One Run in this Project, whichever agent owns it. See :meth:`get_session_row`."""
        project_id = scope.project_id
        row = self._conn.execute(
            "SELECT * FROM runs WHERE run_id = ? AND project_id = ?",
            (run_id, project_id),
        ).fetchone()
        if row is None:
            raise ProjectNotFoundError("run not found")
        return row

    @staticmethod
    def _paginate(rows, limit: int, id_column: str):
        """Trim the over-fetched row and derive the next page's position.

        One extra row is fetched so "is there a next page?" is answered by
        evidence rather than by guessing from a full page -- a page that happens
        to end exactly on the boundary must not advertise a next page that turns
        out to be empty.
        """
        assert_sortable(rows, column="_sort_value")
        if len(rows) <= limit:
            return list(rows), None
        page = list(rows[:limit])
        last = page[-1]
        return page, (last["_sort_value"], last[id_column])

    def list_sessions_for_project(
        self, *, scope: OperatorProjectScope, limit: int = 50, offset: int = 0,
    ) -> list[sqlite3.Row]:
        """Sessions in this Project **across every agent**.

        This is the read an agent credential can never perform, and the reason
        this class exists rather than a boolean on the agent path.

        Ordered by the shared normalization, identically to
        :meth:`list_sessions_page` — see :meth:`list_projects` for why the raw
        column is not compared.
        """
        project_id = scope.project_id
        return self._conn.execute(
            f"""SELECT session_id, project_id, owner_agent_id, status,
                       started_at, ended_at, summary
                  FROM sessions
                 WHERE project_id = ?
                 {self.SESSION_ORDER.order_by()} LIMIT ? OFFSET ?""",  # nosec B608
            (project_id, limit, offset),
        ).fetchall()


class ProjectOperatorService:
    """Operator/UI reads bound to one authenticated deployment operator.

    Operator authentication remains a transport concern, but its result is
    explicit here and on every repository call.  Project selection produces an
    :class:`OperatorProjectScope`; no repository method accepts a bare optional
    agent id or a flag that widens an agent-owned query.
    """

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        operator: OperatorContext,
        repository: OperatorProjectReadRepository | None = None,
    ) -> None:
        if not isinstance(operator, OperatorContext):
            raise TypeError("operator must be an OperatorContext")
        self._operator = operator
        self._repository = repository or SqliteOperatorProjectRepository(conn)

    def _scope(self, project_id: str) -> OperatorProjectScope:
        return self._operator.project(project_id)

    def get_project(self, *, project_id: str) -> Project:
        return self._repository.get_project(scope=self._scope(project_id))

    def list_projects(self, *, limit: int = 50, offset: int = 0) -> list[Project]:
        return self._repository.list_projects(
            operator=self._operator, limit=limit, offset=offset,
        )

    def project_keys_for(self, *, project_ids) -> dict[str, list[str]]:
        return self._repository.project_keys_for(
            operator=self._operator, project_ids=project_ids,
        )

    def project_counts_for(self, *, project_ids) -> dict[str, ProjectCounts]:
        return self._repository.project_counts_for(
            operator=self._operator, project_ids=project_ids,
        )

    def project_keys(self, *, project_id: str) -> list[str]:
        return self._repository.project_keys(scope=self._scope(project_id))

    def list_projects_page(
        self, *, query: ProjectQuery, cursor=None,
    ) -> tuple[list[Project], tuple[str, str] | None]:
        return self._repository.list_projects_page(
            operator=self._operator, query=query, cursor=cursor,
        )

    def list_sessions_page(
        self, *, project_id: str, query: SessionQuery, cursor=None,
    ) -> tuple[list[sqlite3.Row], tuple[str, str] | None]:
        return self._repository.list_sessions_page(
            scope=self._scope(project_id), query=query, cursor=cursor,
        )

    def list_runs_page(
        self, *, project_id: str, query: RunQuery, cursor=None,
    ) -> tuple[list[sqlite3.Row], tuple[str, str] | None]:
        return self._repository.list_runs_page(
            scope=self._scope(project_id), query=query, cursor=cursor,
        )

    def list_actions_page(
        self, *, project_id: str, query: ActionQuery, cursor=None,
    ):
        return self._repository.list_actions_page(
            scope=self._scope(project_id), query=query, cursor=cursor,
        )

    def get_session_row(
        self, *, project_id: str, session_id: str,
    ) -> sqlite3.Row:
        return self._repository.get_session_row(
            scope=self._scope(project_id), session_id=session_id,
        )

    def get_run_row(self, *, project_id: str, run_id: str) -> sqlite3.Row:
        return self._repository.get_run_row(
            scope=self._scope(project_id), run_id=run_id,
        )

    def list_sessions_for_project(
        self, *, project_id: str, limit: int = 50, offset: int = 0,
    ) -> list[sqlite3.Row]:
        return self._repository.list_sessions_for_project(
            scope=self._scope(project_id), limit=limit, offset=offset,
        )


# Compatibility name for callers that imported the old read façade.  It now
# names the scoped service rather than the SQL implementation.
ProjectOperatorReads = ProjectOperatorService
