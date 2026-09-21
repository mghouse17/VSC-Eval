"""Authenticated persistent Session/Run lifecycle with outer idempotency."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from typing import Any, Mapping

from voscus.db import domain_store
from voscus.db.operation_ledger import normalize_project_scope
from voscus.db.cursor import fingerprint as cursor_fingerprint
from voscus.db.errors import HierarchyIncompleteError, HierarchyMismatchError
from voscus.db.last_activity import (
    last_activity_for,
    run_last_activity_at,
    session_last_activity_at,
)
from voscus.db.listing import (
    NORMALIZED_INSTANT,
    ActionQuery,
    OrderSpec,
    RunQuery,
    SessionQuery,
    assert_sortable,
)
from voscus.db.project_service import ProjectNotFoundError, ProjectService
from voscus.db.serialization import dumps_json
from voscus.db.store import append_audit_event
from voscus.db.txn import immediate_transaction
from voscus.domain_model.action import ActorRef
from voscus.domain_model.common import LifecycleError
from voscus.domain_model.enums import (
    ActorType,
    ProjectStatus,
    RunStatus,
    SessionStatus,
    TERMINAL_RUN_STATUSES,
    TERMINAL_SESSION_STATUSES,
)
from voscus.domain_model.lifecycle_transitions import (
    validate_run_transition,
    validate_session_transition,
)
from voscus.domain_model.provenance import (
    validate_provenance_metadata,
    without_provenance,
)
from voscus.domain_model.run import Run
from voscus.projection.actions import action_read_models
from voscus.domain_model.session import Session

__all__ = [
    "LifecycleConflictError",
    "LifecycleNotFoundError",
    "LifecycleTransitionError",
    "ProjectArchivedError",
    "SessionHasRunningRunsError",
    "SessionRunLifecycleService",
]


class LifecycleConflictError(RuntimeError):
    """An outer operation key was reused for materially different intent."""


class LifecycleNotFoundError(RuntimeError):
    """The resource is missing or outside the authenticated ownership scope."""


class LifecycleTransitionError(RuntimeError):
    """A terminal lifecycle transition contradicts persisted state."""


class ProjectArchivedError(LifecycleTransitionError):
    """A new Session was requested under an archived Project.

    A subclass so any handler already catching LifecycleTransitionError keeps
    working, with its own code so the caller can tell "this Project is closed"
    from "this transition is illegal" -- they need different fixes.

    Deliberately NOT a 404. The caller reached this only by resolving a key it
    holds a grant for, so the Project's existence is not a secret from it; the
    non-disclosure boundary was already crossed, correctly, one step earlier.
    """

    code = "project_archived"


class SessionHasRunningRunsError(LifecycleTransitionError):
    """A Session was completed while a child Run had not finished.

    Only COMPLETED is gated. Declaring a Session successfully complete while a
    child is still executing would make the recorded history self-contradictory;
    failing, cancelling or expiring it makes no such claim, and gating those
    would leave the future reaper unable to close an abandoned Session whose
    Runs were abandoned with it.
    """

    code = "session_has_running_runs"


def _paginate(rows, limit: int, id_column: str):
    """Trim the over-fetched row and derive the next page's position.

    One extra row is fetched so "is there a next page?" is answered by evidence:
    a page that ends exactly on the boundary must not advertise a next page that
    turns out to be empty.
    """
    assert_sortable(rows, column="_sort_value")
    if len(rows) <= limit:
        return list(rows), None
    page = list(rows[:limit])
    last = page[-1]
    return page, (last["_sort_value"], last[id_column])


def _fingerprint(kind: str, payload: Mapping[str, Any]) -> str:
    canonical = dumps_json({"kind": kind, **dict(payload)})
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _now() -> datetime:
    return datetime.now(UTC)


# The complement of TERMINAL_RUN_STATUSES rather than a literal ('running',):
# a Run reserved as PENDING is equally unfinished, and deriving the set here
# means a future RunStatus member is covered without editing this guard.
_OPEN_RUN_STATUSES: tuple[str, ...] = tuple(
    sorted(status.value for status in RunStatus if status not in TERMINAL_RUN_STATUSES)
)

# Terminal outcomes whose meaning is lost without a stated reason. COMPLETED
# needs none (a Session with no notable result is legitimate history) and
# EXPIRED needs none because the future reaper, not a caller, supplies it.
_SUMMARY_REQUIRED_STATUSES: frozenset[SessionStatus] = frozenset(
    {SessionStatus.FAILED, SessionStatus.CANCELLED}
)


# The Run half of the same rule. Kept as its own constant rather than a shared
# one: the two vocabularies are different enums, and a Session's EXPIRED and a
# Run's TIMED_OUT are the machine-generated outcomes that legitimately arrive
# with nothing to say.
_RUN_SUMMARY_REQUIRED_STATUSES: frozenset[RunStatus] = frozenset(
    {RunStatus.FAILED, RunStatus.CANCELLED}
)


def _require_run_terminal_evidence(status: RunStatus, summary: str | None) -> None:
    """Enforce the reason a terminal Run outcome needs to stay meaningful.

    FAILED and CANCELLED require a non-empty summary; SUCCEEDED and TIMED_OUT do
    not -- a Run that simply finished, or that a timeout ended, has no narrative
    a caller could honestly supply.

    ``.strip()`` so a single space cannot satisfy the requirement, but ONLY the
    emptiness check strips: the caller's exact bytes are stored and fingerprinted,
    because normalizing before hashing would let two different requests replay as
    one.

    Raises LifecycleError (a DomainModelError -> HTTP 400): a missing required
    field is a malformed request, not a lifecycle conflict.
    """
    if status in _RUN_SUMMARY_REQUIRED_STATUSES and not (summary or "").strip():
        raise LifecycleError(
            f"run status {status.value!r} requires a non-empty summary "
            "stating the reason"
        )


def _require_terminal_evidence(status: SessionStatus, summary: str | None) -> None:
    """Enforce the reason a terminal outcome needs to stay meaningful.

    FAILED and CANCELLED require a non-empty summary; ``.strip()`` so a single
    space cannot satisfy the requirement. Only the emptiness CHECK strips -- the
    caller's exact bytes are what gets stored and fingerprinted, because
    normalizing before hashing would let two different requests replay as one.

    Raises LifecycleError (a DomainModelError -> HTTP 400): a missing required
    field is a malformed request, not a lifecycle conflict.
    """
    if status in _SUMMARY_REQUIRED_STATUSES and not (summary or "").strip():
        raise LifecycleError(
            f"session status {status.value!r} requires a non-empty summary "
            "stating the reason"
        )


class SessionRunLifecycleService:
    """Sole writer for agent-owned API Session and Run records.

    **Agent-facing only.** Every read here requires BOTH a resolved
    ``project_id`` AND agent ownership. There is deliberately no way to widen
    one of these queries to a whole Project: operator/UI Project-wide reads
    live on :class:`voscus.db.project_service.ProjectOperatorReads`, a separate
    class with no agent parameter at all (docs/phase2-scope.md §10.6 D4).

    Two scopes travel together and must not be confused:

    ``project_key``   the caller-supplied lookup string. Scopes idempotency
                      keys ONLY — ``(owner_agent_id, project_scope,
                      idempotency_key)`` uniqueness is unchanged from Phase 1.
    ``project_id``    the resolved durable identity. **The authorization
                      subject.** Every ownership predicate filters on this.
    """

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._projects = ProjectService(conn)

    def start_session(  # pylint: disable=too-many-arguments
        self, *, agent_id: str, project_scope: str | None, agent_name: str,
        metadata: Mapping[str, Any], operation_key: str,
    ) -> tuple[Session, bool]:
        """Create ACTIVE session or replay the matching outer operation key."""
        scope = normalize_project_scope(project_scope)
        fingerprint = _fingerprint(
            "start_session", {"agent_name": agent_name, "metadata": dict(metadata)},
        )
        with immediate_transaction(self._conn):
            # Authorization is resolved FIRST, so it covers replays too. The
            # other three methods here already did; this one checked its replay
            # row first, which meant an exact retry kept succeeding after the
            # agent's grant was revoked. A replay returns already-committed
            # state, but the caller must still be entitled to read it back.
            project_id = self._resolve_project_id(agent_id, scope)
            # The key scopes the idempotency namespace (unchanged from Phase 1).
            existing = self._conn.execute(
                """SELECT session_id, create_fingerprint FROM sessions
                   WHERE owner_agent_id = ? AND project_scope = ?
                     AND create_idempotency_key = ?""",
                (agent_id, scope, operation_key),
            ).fetchone()
            if existing is not None:
                if existing["create_fingerprint"] != fingerprint:
                    raise LifecycleConflictError("session operation key conflict")
                session = domain_store.load_session(self._conn, existing["session_id"])
                assert session is not None
                return session, False
            # Archiving refuses NEW Sessions only, so this sits after the replay
            # branch: a Session created while the Project was active keeps
            # replaying afterwards, because that returns history rather than
            # extending it.
            self._refuse_archived_project(project_id)
            session = Session(
                project_id=project_id,
                actor=ActorRef(
                    actor_type=ActorType.AGENT, actor_id=agent_id, agent_name=agent_name,
                ),
                source="api", metadata=dict(metadata),
            )
            domain_store.insert_session(self._conn, session)
            self._conn.execute(
                """UPDATE sessions
                   SET owner_agent_id = ?, project_scope = ?,
                       create_idempotency_key = ?, create_fingerprint = ?
                   WHERE session_id = ?""",
                (agent_id, scope, operation_key, fingerprint, session.session_id),
            )
            append_audit_event(
                self._conn, event_type="session_started",
                actor_type="agent", actor_id=agent_id,
                metadata={
                    "session_id": session.session_id, "project_id": project_id,
                    "project_scope": scope, "agent_name": agent_name,
                },
            )
            return session, True

    def get_session_for_agent(
        self, session_id: str, *, agent_id: str, project_scope: str | None,
    ) -> tuple[Session, str | None]:
        """Read one Session, requiring Project AND agent ownership.

        Named ``_for_agent`` so the authorization dimension is visible at every
        call site; the Project-wide counterpart is
        ``ProjectOperatorReads.list_sessions_for_project``.
        """
        scope = normalize_project_scope(project_scope)
        project_id = self._resolve_project_id(agent_id, scope)
        row = self._owned_session_row(session_id, agent_id, project_id)
        session = domain_store.load_session(self._conn, session_id)
        assert session is not None
        return session, row["summary"]

    def complete_session(  # pylint: disable=too-many-arguments,too-many-locals
        self, session_id: str, *, agent_id: str, project_scope: str | None,
        status: SessionStatus, summary: str | None, operation_key: str,
    ) -> tuple[Session, str | None]:
        """Terminally transition a session. Returns (Session, summary).

        ``summary`` is a raw SQL column (not part of the ``Session`` domain
        model), matching how ``runs.summary``/``objective`` are already
        handled — see ``complete_run`` below.
        """
        if status not in TERMINAL_SESSION_STATUSES:
            raise LifecycleTransitionError("session completion status is not terminal")
        scope = normalize_project_scope(project_scope)
        fingerprint = _fingerprint(
            "complete_session", {
                "session_id": session_id, "status": status.value, "summary": summary,
            },
        )
        with immediate_transaction(self._conn):
            project_id = self._resolve_project_id(agent_id, scope)
            row = self._owned_session_row(session_id, agent_id, project_id)
            self._check_completion_key(
                "sessions", "session_id", row, session_id, agent_id, scope,
                operation_key, fingerprint,
            )
            # Replay is identified by the operation KEY, never by the resulting
            # status. Returning success merely because the stored status already
            # equals the requested one would mean a brand-new request could
            # re-assert a settled outcome and be told it succeeded -- which is
            # exactly what "terminal states have no outgoing transitions" denies.
            #
            # This runs before BOTH validations below, and that order is
            # load-bearing: a Session completed before the evidence rule existed
            # (a historical `failed` row with no summary) must still replay on
            # its original key rather than be retro-validated against a rule it
            # predates.
            if self._is_exact_replay(row, operation_key, fingerprint):
                session = domain_store.load_session(self._conn, session_id)
                assert session is not None
                return session, row["summary"]
            current = SessionStatus(row["status"])
            # Evidence first: a missing required field is a malformed request
            # (400), not a lifecycle conflict (409), and the two carry different
            # exception types precisely so the routes cannot collapse them.
            _require_terminal_evidence(status, summary)
            try:
                validate_session_transition(current, status)
            except LifecycleError as exc:
                # The matrix speaks the domain's language (LifecycleError, which
                # the routes map to 400). A refused transition is a 409, so it is
                # translated here -- around this call ONLY. Widening this except
                # to the method body would swallow the evidence error above and
                # turn every 400 into a 409.
                raise LifecycleTransitionError(str(exc)) from exc
            if status is SessionStatus.COMPLETED:
                self._refuse_open_child_runs(session_id)
            # The ownership predicate is repeated in the UPDATE itself, not
            # merely proven by _owned_session_row above. Relying on an earlier
            # statement in the transaction makes correctness POSITIONAL — a
            # later reorder would silently drop the check with no test failing.
            ended_at = _now().isoformat()
            failure_code = "reported_failed" if status is SessionStatus.FAILED else None
            failure_summary = summary if status is SessionStatus.FAILED else None
            updated = self._conn.execute(
                """UPDATE sessions SET status = ?, ended_at = ?,
                       failure_code = ?, failure_summary = ?, summary = ?,
                       completion_idempotency_key = ?, completion_fingerprint = ?
                   WHERE session_id = ? AND owner_agent_id = ? AND project_id = ?
                     AND status = 'active'""",
                (
                    status.value, ended_at, failure_code, failure_summary, summary,
                    operation_key, fingerprint, session_id, agent_id, project_id,
                ),
            )
            if updated.rowcount != 1:
                raise LifecycleTransitionError("session state changed")
            append_audit_event(
                self._conn, event_type="session_completed",
                actor_type="agent", actor_id=agent_id,
                metadata={
                    "session_id": session_id, "project_id": row["project_id"],
                    "status": status.value, "summary": summary,
                },
            )
            session = domain_store.load_session(self._conn, session_id)
            assert session is not None
            return session, summary

    def start_run(  # pylint: disable=too-many-arguments
        self, session_id: str, *, agent_id: str, project_scope: str | None,
        objective: str, metadata: Mapping[str, Any], operation_key: str,
    ) -> tuple[Run, bool]:
        scope = normalize_project_scope(project_scope)
        # Validated HERE, in the service, not only in the route: a direct
        # SessionRunLifecycleService caller must not be able to write a reserved
        # key the HTTP surface would have refused.
        validate_provenance_metadata(metadata)
        fingerprint = self._run_create_fingerprint(session_id, objective, metadata)
        with immediate_transaction(self._conn):
            project_id = self._resolve_project_id(agent_id, scope)
            session_row = self._owned_session_row(session_id, agent_id, project_id)
            existing = self._conn.execute(
                """SELECT run_id, session_id, objective, metadata_json,
                          create_fingerprint
                   FROM runs
                   WHERE owner_agent_id = ? AND project_scope = ?
                     AND create_idempotency_key = ?""",
                (agent_id, scope, operation_key),
            ).fetchone()
            if existing is not None:
                if not self._is_same_run_intent(existing, fingerprint):
                    raise LifecycleConflictError("run operation key conflict")
                run = domain_store.load_run(self._conn, existing["run_id"])
                assert run is not None
                return run, False
            if SessionStatus(session_row["status"]) is not SessionStatus.ACTIVE:
                raise LifecycleTransitionError("cannot start a run in a terminal session")
            started = _now()
            run = Run(
                project_id=session_row["project_id"], session_id=session_id,
                run_type="agent_task", status=RunStatus.RUNNING,
                initiated_by=agent_id, started_at=started, metadata=dict(metadata),
                # Schema-reserved and deliberately unpopulated
                # (docs/phase2-scope.md 4). Passed explicitly rather than left to
                # the dataclass defaults so the intent is visible at the one
                # managed creation site, and so a future reopening is an edit
                # here rather than an omission nobody notices. Migration 040
                # enforces the same invariant structurally.
                parent_run_id=None, retry_of_run_id=None, sequence_number=None,
            )
            domain_store.insert_run(self._conn, run)
            self._conn.execute(
                """UPDATE runs SET owner_agent_id = ?, project_scope = ?, objective = ?,
                       create_idempotency_key = ?, create_fingerprint = ?
                   WHERE run_id = ?""",
                (agent_id, scope, objective, operation_key, fingerprint, run.run_id),
            )
            append_audit_event(
                self._conn, event_type="run_started",
                actor_type="agent", actor_id=agent_id,
                metadata={
                    "run_id": run.run_id, "session_id": session_id,
                    "project_id": session_row["project_id"], "objective": objective,
                },
            )
            return run, True

    def get_run_for_agent(
        self, run_id: str, *, agent_id: str, project_scope: str | None,
    ) -> tuple[Run, str, str | None]:
        """Read one Run, requiring Project AND agent ownership."""
        scope = normalize_project_scope(project_scope)
        project_id = self._resolve_project_id(agent_id, scope)
        row = self._owned_run_row(run_id, agent_id, project_id)
        run = domain_store.load_run(self._conn, run_id)
        assert run is not None
        return run, row["objective"], row["summary"]

    # ------------------------------------------------------------------ lists
    #
    # THE SCOPE SPLIT (docs/domain-model.md, "Repository and service ownership").
    #
    # Each read comes in two halves. The public half takes the caller-facing
    # ``project_scope`` -- a lookup KEY, not an authorization subject -- and
    # resolves it. The query half takes canonical ``project_id`` AND ``agent_id``
    # and does nothing but SQL.
    #
    # That split is the point. A query method that accepted a key would be one
    # refactor away from resolving ownership itself, and a query method with a
    # defaultable ``agent_id`` would be one keyword away from a Project-wide
    # read. Neither is possible here: both scope arguments are required
    # positional-keyword, and there is no flag that removes a predicate.
    #
    # Direction differs by entity, deliberately. Sessions ascend, matching the
    # already-shipped ``GET /projects/{id}/sessions`` so one entity does not have
    # two orders. Runs have no shipped order, so they take the newest-first
    # convention the rest of the read model uses.

    SESSION_ORDER = OrderSpec("started_at", "session_id", descending=False)
    RUN_ORDER = OrderSpec("created_at", "run_id", descending=True)

    def list_sessions_for_agent(
        self, *, project_id: str, agent_id: str, query: SessionQuery, cursor=None,
    ) -> tuple[list[sqlite3.Row], tuple[str, str] | None]:
        """Sessions owned by ``agent_id`` in ``project_id``. BOTH are required.

        ``project_id`` is the resolved durable identity, never the caller's key:
        the key scopes idempotency, the id carries authority (§10.6).
        """
        order = self.SESSION_ORDER
        clauses = ["project_id = ?", "owner_agent_id = ?"]
        params: list[Any] = [project_id, agent_id]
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

    def list_runs_for_agent(
        self, *, project_id: str, agent_id: str, query: RunQuery, cursor=None,
    ) -> tuple[list[sqlite3.Row], tuple[str, str] | None]:
        """Runs owned by ``agent_id`` in ``project_id``, newest first.

        ``created_at`` orders these, not ``started_at``: ``started_at`` is
        NULLABLE for legacy PENDING Runs, and a NULL sort value normalizes to
        NULL, which the keyset predicate excludes -- making those Runs
        unreachable on every page after the first.

        ``query.session_id`` narrows to one Session. It is a filter, never the
        authorization: a Session belonging to another agent simply matches
        nothing, because the ownership predicate is applied regardless.
        """
        order = self.RUN_ORDER
        clauses = ["project_id = ?", "owner_agent_id = ?"]
        params: list[Any] = [project_id, agent_id]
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

    def list_actions_for_agent(
        self, *, project_id: str, agent_id: str, query: ActionQuery, cursor=None,
    ):
        """Actions belonging to ``agent_id`` in ``project_id``, newest first.

        Ownership comes from ``actions.agent_id`` -- the same link ``/decisions``
        enforces -- AND from Project linkage. Both are required; neither is
        defaultable.

        Only FULLY LINKED Actions appear. A Phase 1 standalone Action has a null
        ``project_id``, so the scope predicate excludes it by construction rather
        than by a special case; it stays readable through its own compatible path
        (``domain_store.load_canonical_action``), exactly as before.
        """
        order = self.ACTION_ORDER
        params: list[Any] = [project_id, agent_id]
        clauses = self._action_clauses(
            query, extra=["a.project_id = ?", "a.agent_id = ?"], params=params,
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

    def actions_page(
        self, *, agent_id: str, project_scope: str | None, query: ActionQuery, cursor=None,
    ):
        """Resolve the caller's key, then read. Returns (models, next)."""
        project_id = self._resolve_project_id(
            agent_id, normalize_project_scope(project_scope),
        )
        rows, nxt = self.list_actions_for_agent(
            project_id=project_id, agent_id=agent_id, query=query, cursor=cursor,
        )
        return action_read_models(self._conn, rows, project_id=project_id), nxt

    # -- public, key-resolving wrappers ------------------------------------

    def sessions_page(
        self, *, agent_id: str, project_scope: str | None, query: SessionQuery, cursor=None,
    ):
        """Resolve the caller's key, then read. Returns (rows, next, activity).

        Authorization happens HERE, in resolution: an agent without a grant for
        the key gets the same non-disclosing error as one asking for a Project
        that does not exist.
        """
        project_id = self._resolve_project_id(
            agent_id, normalize_project_scope(project_scope),
        )
        rows, nxt = self.list_sessions_for_agent(
            project_id=project_id, agent_id=agent_id, query=query, cursor=cursor,
        )
        # Batched: deriving this per row would be ~6 queries each.
        activity = last_activity_for(
            self._conn, scope="session_id",
            scope_ids=[row["session_id"] for row in rows],
        )
        return rows, nxt, activity

    def runs_page(
        self, *, agent_id: str, project_scope: str | None, query: RunQuery, cursor=None,
    ):
        """See :meth:`sessions_page`."""
        project_id = self._resolve_project_id(
            agent_id, normalize_project_scope(project_scope),
        )
        rows, nxt = self.list_runs_for_agent(
            project_id=project_id, agent_id=agent_id, query=query, cursor=cursor,
        )
        activity = last_activity_for(
            self._conn, scope="run_id", scope_ids=[row["run_id"] for row in rows],
        )
        return rows, nxt, activity

    def scope_fingerprint_for(self, *, agent_id: str, project_scope: str | None) -> str:
        """The cursor scope binding for this authenticated caller.

        A fingerprint of the RESOLVED identity, so agent B cannot resume agent
        A's traversal even before the ownership predicate runs. It is a digest,
        never the ids themselves -- a cursor carries no authorization and should
        not carry an identity either.
        """
        project_id = self._resolve_project_id(
            agent_id, normalize_project_scope(project_scope),
        )
        return cursor_fingerprint({"project_id": project_id, "agent_id": agent_id})

    # ---------------------------------------------------------------- activity
    #
    # Thin wrappers, deliberately. The derivation itself lives in
    # voscus.db.last_activity so its trust rules -- which records count, which
    # are merely operational, why the comparison is by parsed instant -- are
    # stated in one reviewable place instead of being spread across the service.
    #
    # Neither method authorizes. They are called from inside the
    # ownership-filtered reads below, after the caller has already been proven
    # entitled to the row, so they can never widen what a caller can see.

    def last_activity_for_session(self, session_id: str) -> datetime | None:
        """Latest trusted activity for a Session and all of its Runs."""
        return session_last_activity_at(self._conn, session_id)

    def last_activity_for_run(self, run_id: str) -> datetime | None:
        """Latest trusted activity for one Run."""
        return run_last_activity_at(self._conn, run_id)

    def resolve_hierarchy(  # pylint: disable=too-many-arguments
        self, *, agent_id: str, project_scope: str | None,
        session_id: str | None, run_id: str | None,
        require_active: bool,
    ) -> tuple[str | None, str | None, str | None]:
        """Authorize and resolve an optional Session/Run linkage.

        Returns either ``(None, None, None)`` (standalone) or a fully populated
        triple. There is deliberately no third shape: an Action is wholly
        outside the Phase 2 hierarchy or wholly inside it
        (docs/phase2-scope.md 5.4).

        Order is load-bearing. **Authorization is resolved before shape** so an
        id the caller may not see raises the non-disclosing
        ``LifecycleNotFoundError``, and ``HierarchyMismatchError`` is reachable
        only once the caller is authorized for BOTH ids under the resolved
        (project_id, agent) pair — at which point 409 reveals nothing they were
        not already entitled to.
        """
        if session_id is None and run_id is None:
            return None, None, None
        if session_id is None or run_id is None:
            # Half-linked. Refused before any lookup, so it discloses nothing.
            missing = "run_id" if run_id is None else "session_id"
            raise HierarchyIncompleteError(
                f"linking to a Phase 2 workflow requires both session_id and "
                f"run_id; {missing} is missing"
            )
        scope = normalize_project_scope(project_scope)
        project_id = self._resolve_project_id(agent_id, scope)
        session = self._owned_session_row(session_id, agent_id, project_id)
        if require_active and SessionStatus(session["status"]) is not SessionStatus.ACTIVE:
            raise LifecycleTransitionError("session is terminal")
        run = self._owned_run_row(run_id, agent_id, project_id)
        if run["session_id"] != session_id:
            # Both ids authorized under this project+agent, but they are not one
            # hierarchy. Naming that is safe precisely because authorization
            # already passed for both.
            raise HierarchyMismatchError(
                f"run {run_id!r} belongs to session {run['session_id']!r}, "
                f"not {session_id!r}"
            )
        if require_active and RunStatus(run["status"]) is not RunStatus.RUNNING:
            raise LifecycleTransitionError("run is not running")
        return session["project_id"], session_id, run_id

    def complete_run(  # pylint: disable=too-many-arguments,too-many-locals
        self, run_id: str, *, agent_id: str, project_scope: str | None,
        status: RunStatus, summary: str | None, operation_key: str,
    ) -> tuple[Run, str, str | None]:
        # No membership guard here, and none below on the current status. The
        # transition matrix is the SOLE authority: a non-terminal target is
        # refused because no state has an edge to one, and a terminal source is
        # refused because every terminal state has an empty edge set. Keeping a
        # second copy of those rules here would mean a change to the matrix could
        # be silently overridden by a stale `if`.
        scope = normalize_project_scope(project_scope)
        fingerprint = _fingerprint(
            "complete_run", {
                "run_id": run_id, "status": status.value, "summary": summary,
            },
        )
        with immediate_transaction(self._conn):
            project_id = self._resolve_project_id(agent_id, scope)
            row = self._owned_run_row(run_id, agent_id, project_id)
            self._check_completion_key(
                "runs", "run_id", row, run_id, agent_id, scope,
                operation_key, fingerprint,
            )
            # Same replay-identity rule as complete_session: one concept, one
            # rule. Without this a new key could re-assert a Run's settled
            # outcome and be answered 200 while the Session surface answered 409.
            if self._is_exact_replay(row, operation_key, fingerprint):
                run = domain_store.load_run(self._conn, run_id)
                assert run is not None
                return run, row["objective"], row["summary"]
            current = RunStatus(row["status"])
            # Evidence first: a missing required field is a malformed request
            # (400), not a lifecycle conflict (409), and the two carry different
            # exception types precisely so the routes cannot collapse them.
            _require_run_terminal_evidence(status, summary)
            try:
                validate_run_transition(current, status)
            except LifecycleError as exc:
                # Scoped to THIS call only. Widening the except to the method
                # body would swallow the evidence error above and turn every 400
                # into a 409.
                raise LifecycleTransitionError(str(exc)) from exc
            now = _now()
            failure_code = "reported_failed" if status is RunStatus.FAILED else None
            failure_summary = summary if status is RunStatus.FAILED else None
            updated = self._conn.execute(
                """UPDATE runs SET status = ?, completed_at = ?, updated_at = ?,
                       failure_code = ?, failure_summary = ?, summary = ?,
                       completion_idempotency_key = ?, completion_fingerprint = ?
                   WHERE run_id = ? AND owner_agent_id = ? AND project_id = ?
                     AND status = 'running'""",
                (
                    status.value, now.isoformat(), now.isoformat(), failure_code,
                    failure_summary, summary, operation_key, fingerprint, run_id,
                    agent_id, project_id,
                ),
            )
            if updated.rowcount != 1:
                raise LifecycleTransitionError("run state changed")
            append_audit_event(
                self._conn, event_type="run_completed",
                actor_type="agent", actor_id=agent_id,
                metadata={
                    "run_id": run_id, "session_id": row["session_id"],
                    "project_id": row["project_id"], "status": status.value,
                    "summary": summary,
                },
            )
            run = domain_store.load_run(self._conn, run_id)
            assert run is not None
            return run, row["objective"], summary

    @staticmethod
    def _run_create_fingerprint(
        session_id: str, objective: str | None, metadata: Mapping[str, Any],
    ) -> str:
        """The creation fingerprint, with reserved provenance excluded.

        Provenance does not participate in idempotency identity, so a retry
        issued after an SDK upgrade must replay rather than conflict. Excluding
        by explicit key (``without_provenance``) rather than by prefix keeps
        that rule independent of the one that refuses unknown reserved keys.
        """
        return _fingerprint(
            "start_run", {
                "session_id": session_id, "objective": objective,
                "metadata": without_provenance(metadata),
            },
        )

    def _is_same_run_intent(self, existing: sqlite3.Row, fingerprint: str) -> bool:
        """Whether a stored Run represents the same creation intent.

        Two tiers, because the fingerprint ALGORITHM changed when provenance was
        excluded from it. A Run created before that change stored a fingerprint
        computed over its full metadata; if it happened to carry a recognised
        ``voscus.*`` key, the same retry now normalizes that key away and
        produces a different hash. Comparing only the stored value would answer
        409 to a request that is byte-for-byte the one that created the row --
        breaking replay for records that already exist.

        So: accept a direct match, otherwise recompute the NORMALIZED
        fingerprint from the stored row's own intent and compare that. The row
        is never rewritten either way; provenance is first-write-wins.
        """
        if existing["create_fingerprint"] == fingerprint:
            return True
        stored_metadata = json.loads(existing["metadata_json"] or "{}")
        return self._run_create_fingerprint(
            existing["session_id"], existing["objective"], stored_metadata,
        ) == fingerprint

    @staticmethod
    def _is_exact_replay(
        row: sqlite3.Row, operation_key: str, fingerprint: str,
    ) -> bool:
        """Whether this request is a retry of the one that wrote ``row``.

        Both halves are checked even though ``_check_completion_key`` has
        already refused a key match carrying a different fingerprint: the
        redundancy is deliberate, so this predicate stays correct on its own
        terms and survives a reordering of the checks above it.
        """
        return (
            row["completion_idempotency_key"] == operation_key
            and row["completion_fingerprint"] == fingerprint
        )

    def _refuse_archived_project(self, project_id: str) -> None:
        """Refuse new Sessions under an archived Project."""
        row = self._conn.execute(
            "SELECT status FROM projects WHERE project_id = ?", (project_id,),
        ).fetchone()
        if row is None:
            # A grant resolved to a Project that is not there. Fail closed and
            # non-disclosingly rather than proceed on a dangling reference.
            raise LifecycleNotFoundError("project not found")
        if row["status"] == ProjectStatus.ARCHIVED.value:
            raise ProjectArchivedError(
                f"project {project_id!r} is archived and accepts no new sessions"
            )

    def _refuse_open_child_runs(self, session_id: str) -> None:
        """Refuse COMPLETED while any child Run is still unfinished."""
        placeholders = ", ".join("?" * len(_OPEN_RUN_STATUSES))
        open_run = self._conn.execute(
            f"""SELECT run_id FROM runs
                WHERE session_id = ? AND status IN ({placeholders})
                LIMIT 1""",  # nosec B608 - placeholders counted from a fixed enum
            (session_id, *_OPEN_RUN_STATUSES),
        ).fetchone()
        if open_run is not None:
            raise SessionHasRunningRunsError(
                f"session {session_id!r} cannot be completed while run "
                f"{open_run['run_id']!r} is still open; complete its runs first, "
                "or fail/cancel the session instead"
            )

    def _resolve_project_id(self, agent_id: str, project_key: str) -> str:
        """Resolve a caller key to the durable project_id for authorization.

        Delegates to :meth:`ProjectService.resolve_key_for_agent`, the
        single canonical resolution path in the system, and translates its
        error into this module's vocabulary so callers keep one exception
        type. That translation is the only reason this wrapper exists.

        **Never creates.** An unknown key, or one this agent holds no grant
        for, is an error rather than an invitation to provision -- Projects
        come from the operator-authorized POST /projects and nowhere else
        (docs/phase2-scope.md 10.2). Both misses raise identically, so an
        agent cannot tell 'no such Project' from 'not yours'.
        """
        try:
            return self._projects.resolve_key_for_agent(
                project_key=project_key, agent_id=agent_id,
            )
        except ProjectNotFoundError as exc:
            raise LifecycleNotFoundError("project not found") from exc

    def _owned_session_row(self, session_id: str, agent_id: str, project_id: str):
        """Both authorization dimensions, on the DURABLE identity.

        Filters on project_id, never on the caller-supplied key: the key scopes
        idempotency, the id carries authority (§10.6). Raises the same
        LifecycleNotFoundError whether the row is absent, owned by another
        agent, or in another Project — the non-disclosing contract.
        """
        row = self._conn.execute(
            """SELECT * FROM sessions WHERE session_id = ?
               AND owner_agent_id = ? AND project_id = ?""",
            (session_id, agent_id, project_id),
        ).fetchone()
        if row is None:
            raise LifecycleNotFoundError("session not found")
        return row

    def _owned_run_row(self, run_id: str, agent_id: str, project_id: str):
        """See :meth:`_owned_session_row` — same two dimensions, same contract."""
        row = self._conn.execute(
            """SELECT * FROM runs WHERE run_id = ?
               AND owner_agent_id = ? AND project_id = ?""",
            (run_id, agent_id, project_id),
        ).fetchone()
        if row is None:
            raise LifecycleNotFoundError("run not found")
        return row

    def _check_completion_key(  # pylint: disable=too-many-arguments
        self, table: str, id_column: str, row: sqlite3.Row, resource_id: str,
        agent_id: str, scope: str, operation_key: str, fingerprint: str,
    ) -> None:
        existing = self._conn.execute(
            f"""SELECT {id_column}, completion_fingerprint FROM {table}
                WHERE owner_agent_id = ? AND project_scope = ?
                  AND completion_idempotency_key = ?""",  # nosec B608 - fixed internal names
            (agent_id, scope, operation_key),
        ).fetchone()
        if existing is not None and (
            existing[id_column] != resource_id
            or existing["completion_fingerprint"] != fingerprint
        ):
            raise LifecycleConflictError("completion operation key conflict")
        if row["completion_idempotency_key"] == operation_key and (
            row["completion_fingerprint"] != fingerprint
        ):
            raise LifecycleConflictError("completion operation key conflict")
