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

from __future__ import annotations

import hashlib
import sqlite3
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any, Mapping

from voscus.db import domain_store
from voscus.db.serialization import dumps_json
from voscus.db.store import append_audit_event
from voscus.db.txn import immediate_transaction
from voscus.domain_model.enums import ProjectStatus
from voscus.domain_model.lifecycle_transitions import validate_project_transition
from voscus.domain_model.project import Project

__all__ = [
    "ProjectConflictError",
    "ProjectNotFoundError",
    "ProjectService",
    "ProjectOperatorReads",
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


class ProjectOperatorReads:
    """Deployment-scoped Project reads for authenticated operators.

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

    def get_project(self, *, project_id: str) -> Project:
        project = domain_store.load_project(self._conn, project_id)
        if project is None:
            raise ProjectNotFoundError("project not found")
        return project

    def list_projects(self, *, limit: int = 50, offset: int = 0) -> list[Project]:
        """Every Project in the deployment, oldest first.

        Ordering is ``(created_at, project_id)`` so equal timestamps still sort
        deterministically — a stable page boundary, not an incidental one.
        """
        rows = self._conn.execute(
            """SELECT project_id FROM projects
               ORDER BY created_at ASC, project_id ASC
               LIMIT ? OFFSET ?""",
            (limit, offset),
        ).fetchall()
        projects = []
        for row in rows:
            project = domain_store.load_project(self._conn, row["project_id"])
            if project is not None:
                projects.append(project)
        return projects

    def project_keys(self, *, project_id: str) -> list[str]:
        """Every key resolving to this Project.

        A Project may carry several keys (D7); this is the read side of that
        asymmetry.
        """
        return [
            row["project_key"] for row in self._conn.execute(
                "SELECT project_key FROM project_keys WHERE project_id = ? "
                "ORDER BY project_key ASC",
                (project_id,),
            ).fetchall()
        ]

    def list_sessions_for_project(
        self, *, project_id: str, limit: int = 50, offset: int = 0,
    ) -> list[sqlite3.Row]:
        """Sessions in this Project **across every agent**.

        This is the read an agent credential can never perform, and the reason
        this class exists rather than a boolean on the agent path.
        """
        return self._conn.execute(
            """SELECT session_id, project_id, owner_agent_id, status,
                      started_at, ended_at, summary
               FROM sessions
               WHERE project_id = ?
               ORDER BY started_at ASC, session_id ASC
               LIMIT ? OFFSET ?""",
            (project_id, limit, offset),
        ).fetchall()
