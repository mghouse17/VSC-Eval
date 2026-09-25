# pylint: disable=too-many-lines  # one lifecycle writer; splitting it would put
# the terminal transitions and the guards that gate them in different files.
"""Authenticated persistent Session/Run lifecycle with outer idempotency."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from typing import Any, Mapping, Protocol, runtime_checkable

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
    ActionQuery,
    QueryValidationError,
    RunQuery,
    SessionQuery,
)
from voscus.db.lifecycle_repository import AgentReadRepository, SqliteAgentReadRepository
from voscus.db.project_service import (
    ProjectNotFoundError,
    ProjectService,
    ProjectServiceInterface,
)
from voscus.db.scopes import AgentProjectScope
from voscus.db.serialization import dumps_json
from voscus.db.store import append_audit_event
from voscus.db.txn import immediate_transaction
from voscus.domain_model.action import ActorRef
from voscus.domain_model.common import LifecycleError
from voscus.domain_model.enums import (
    ActorType,
    NON_TERMINAL_EXECUTION_STATUSES,
    NON_TERMINAL_RUN_STATUSES,
    ProjectStatus,
    RunStatus,
    SessionStatus,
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
    "ActionReadServiceInterface",
    "LifecycleConflictError",
    "LifecycleNotFoundError",
    "LifecycleServiceInterface",
    "LifecycleTransitionError",
    "ProjectArchivedError",
    "RunServiceInterface",
    "SessionServiceInterface",
    "SessionHasOpenExecutionsError",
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


class SessionHasOpenExecutionsError(LifecycleTransitionError):
    """A Session was completed while a descendant Execution was unresolved.

    The Run guard above cannot answer this: an Execution outlives no Run
    necessarily, and TIMED_OUT/UNKNOWN Executions are *unresolved*, not
    finished -- reconciliation may still settle them as SUCCEEDED or FAILED.
    Declaring the Session successfully complete first would record an outcome
    the system does not yet know.

    Like the Run guard, COMPLETED only. Cancelling, failing or expiring claims
    no success, and gating those would strand a Session whose Executions were
    abandoned with it.

    The message names **no execution id**: safety membership is deliberately
    broader than what the caller can list (docs/phase2-scope.md §7), so the
    refusal must not become a disclosure channel.
    """

    code = "session_has_open_executions"


def _fingerprint(kind: str, payload: Mapping[str, Any]) -> str:
    canonical = dumps_json({"kind": kind, **dict(payload)})
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _now() -> datetime:
    return datetime.now(UTC)


# The complement of TERMINAL_RUN_STATUSES rather than a literal ('running',):
# a Run reserved as PENDING is equally unfinished, and deriving the set here
# means a future RunStatus member is covered without editing this guard.
_OPEN_RUN_STATUSES: tuple[str, ...] = tuple(
    sorted(status.value for status in NON_TERMINAL_RUN_STATUSES)
)

# The Execution half of the same rule, derived for the same reason. TIMED_OUT
# and UNKNOWN are in here deliberately: they are unresolved outcomes that
# reconciliation may still settle, so treating them as finished would let a
# Session claim success over work whose result nobody knows yet.
_OPEN_EXECUTION_STATUSES: tuple[str, ...] = tuple(
    sorted(status.value for status in NON_TERMINAL_EXECUTION_STATUSES)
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


def _refuse_foreign_agent_filter(query: SessionQuery, agent_id: str) -> None:
    """Refuse an ``agent_id`` filter naming anyone but the authenticated agent.

    Raises :class:`QueryValidationError` -- the same type every other malformed
    filter raises, so the routes map it through one branch to a 400 rather than
    growing a second vocabulary for the same class of mistake.
    """
    if query.agent_id is not None and query.agent_id != agent_id:
        raise QueryValidationError("agent_id must match the authenticated agent")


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

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        reads: AgentReadRepository | None = None,
        projects: ProjectServiceInterface | None = None,
    ) -> None:
        self._conn = conn
        self._projects = projects or ProjectService(conn)
        self._reads = reads or SqliteAgentReadRepository(conn)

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
                # Both guards run inside this transaction, so a concurrent
                # writer cannot open work between the check and the UPDATE.
                self._refuse_open_executions(session_id)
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

    def cancel_session(  # pylint: disable=too-many-arguments
        self, session_id: str, *, agent_id: str, project_scope: str | None,
        summary: str, operation_key: str,
    ) -> tuple[Session, str | None]:
        """Cancel a Session, stating the reason. Returns (Session, summary).

        A typed spelling of :meth:`complete_session` with ``status`` fixed, for
        the route that carries the intent in its path rather than its body. It
        **delegates** rather than reimplementing: the completion fingerprint is
        ``(session_id, status, summary)`` and carries no notion of which route
        asked, so a cancellation replays identically whether it arrived through
        ``POST /sessions/{id}/cancel`` or ``PATCH /sessions/{id}``. A separate
        write path here would give the two routes two fingerprints and turn a
        cross-route retry into a 409.

        ``summary`` is required by signature; its non-emptiness is enforced by
        the shared terminal-evidence rule, so one rule covers both routes.
        """
        return self.complete_session(
            session_id, agent_id=agent_id, project_scope=project_scope,
            status=SessionStatus.CANCELLED, summary=summary,
            operation_key=operation_key,
        )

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

    def list_sessions_for_agent(
        self, *, project_id: str, agent_id: str, query: SessionQuery, cursor=None,
    ) -> tuple[list[sqlite3.Row], tuple[str, str] | None]:
        """Sessions owned by ``agent_id`` in ``project_id``. BOTH are required.

        ``project_id`` is the resolved durable identity, never the caller's key:
        the key scopes idempotency, the id carries authority (§10.6).

        ``query.agent_id`` may only name the authenticated agent. It narrows an
        OPERATOR read to one agent; on this agent-scoped path the ownership
        predicate already pins the answer, so a matching value is a no-op and a
        differing one is refused rather than silently ignored -- a dropped filter
        returns rows the caller did not ask for, and it must not read as though
        the widening had been honoured. The check lives here, on the public
        method, so a direct service caller cannot step around it by not going
        through :meth:`sessions_page`.
        """
        _refuse_foreign_agent_filter(query, agent_id)
        return self._reads.list_sessions(
            scope=AgentProjectScope(project_id=project_id, agent_id=agent_id),
            query=query,
            cursor=cursor,
        )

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
        return self._reads.list_runs(
            scope=AgentProjectScope(project_id=project_id, agent_id=agent_id),
            query=query,
            cursor=cursor,
        )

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
        return self._reads.list_actions(
            scope=AgentProjectScope(project_id=project_id, agent_id=agent_id),
            query=query,
            cursor=cursor,
        )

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
        """Resolve the caller's key, then read.

        Returns ``(rows, next, activity, summaries, run_activity)``, where
        ``summaries`` maps each returned ``session_id`` to its
        :class:`~voscus.db.lifecycle_repository.SessionSummary` and
        ``run_activity`` maps the representative open Runs to their activity.

        Authorization happens HERE, in resolution: an agent without a grant for
        the key gets the same non-disclosing error as one asking for a Project
        that does not exist. Resolution runs BEFORE the ``agent_id`` filter check
        inside :meth:`list_sessions_for_agent`, so a caller with no grant learns
        nothing about its filter being wrong -- non-disclosure outranks a 400.

        **Everything below the page is batched.** Each of these is a fixed
        number of statements whatever the page size, which is the whole reason
        they are not derived per row.
        """
        project_id = self._resolve_project_id(
            agent_id, normalize_project_scope(project_scope),
        )
        rows, nxt = self.list_sessions_for_agent(
            project_id=project_id, agent_id=agent_id, query=query, cursor=cursor,
        )
        session_ids = [row["session_id"] for row in rows]
        # Batched: deriving this per row would be ~6 queries each.
        activity = last_activity_for(
            self._conn, scope="session_id", scope_ids=session_ids,
        )
        summaries = self._reads.session_summaries_for(
            scope=AgentProjectScope(project_id=project_id, agent_id=agent_id),
            session_ids=session_ids,
        )
        # The representative Runs' activity comes from the SAME derivation the
        # Run detail route uses, so the two can never report different instants
        # for one Run.
        run_activity = last_activity_for(
            self._conn, scope="run_id",
            scope_ids=[
                summary.active_run.run_id
                for summary in summaries.values()
                if summary.active_run is not None
            ],
        )
        return rows, nxt, activity, summaries, run_activity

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

    def _refuse_open_executions(self, session_id: str) -> None:
        """Refuse COMPLETED while any descendant Execution is unresolved.

        **Safety membership** (docs/phase2-scope.md §7): an Execution belongs to
        this Session by its own ``session_id``, by its ``run_id`` naming one of
        the Session's Runs, or by its Action belonging to the Session. All three
        are checked, and the guard is deliberately broader than the visible
        membership the list counts use.

        The Action path is not redundancy. ``executions.session_id`` is nullable
        and carries no hierarchy trigger (§5.4), and the ordinary HTTP creation
        path passes only ``project_id`` -- so a perfectly normal Execution under
        a Session has a NULL ``session_id`` and would escape a guard that trusted
        that column alone. Actions DO carry the trigger-enforced hierarchy, which
        is what makes that branch the authoritative one.

        ``EXISTS`` with ``LIMIT 1`` semantics: this asks whether anything is
        open, never how many, and it must not pay for a count.
        """
        placeholders = ", ".join("?" * len(_OPEN_EXECUTION_STATUSES))
        open_execution = self._conn.execute(
            f"""SELECT 1 FROM executions AS e
                 WHERE e.status IN ({placeholders})
                   AND (
                       e.session_id = ?
                       OR e.run_id IN (SELECT run_id FROM runs WHERE session_id = ?)
                       OR e.action_id IN (
                           SELECT action_id FROM actions WHERE session_id = ?
                       )
                   )
                 LIMIT 1""",  # nosec B608 - placeholders counted from a fixed enum
            (*_OPEN_EXECUTION_STATUSES, session_id, session_id, session_id),
        ).fetchone()
        if open_execution is not None:
            # No execution id in the message: this guard sees work the caller
            # may not be able to list, so naming the row would disclose it.
            raise SessionHasOpenExecutionsError(
                f"session {session_id!r} cannot be completed while an execution "
                "in it is still unresolved; resolve or reconcile it first, or "
                "fail/cancel the session instead"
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
        row = self._reads.get_session(
            scope=AgentProjectScope(project_id=project_id, agent_id=agent_id),
            session_id=session_id,
        )
        if row is None:
            raise LifecycleNotFoundError("session not found")
        return row

    def _owned_run_row(self, run_id: str, agent_id: str, project_id: str):
        """See :meth:`_owned_session_row` — same two dimensions, same contract."""
        row = self._reads.get_run(
            scope=AgentProjectScope(project_id=project_id, agent_id=agent_id),
            run_id=run_id,
        )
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


@runtime_checkable
class SessionServiceInterface(Protocol):
    """Application-service contract for Session lifecycle and agent reads."""

    def start_session(  # pylint: disable=too-many-arguments
        self, *, agent_id: str, project_scope: str | None, agent_name: str,
        metadata: Mapping[str, Any], operation_key: str,
    ) -> tuple[Session, bool]: ...

    def get_session_for_agent(
        self, session_id: str, *, agent_id: str, project_scope: str | None,
    ) -> tuple[Session, str | None]: ...

    def complete_session(  # pylint: disable=too-many-arguments
        self, session_id: str, *, agent_id: str, project_scope: str | None,
        status: SessionStatus, summary: str | None, operation_key: str,
    ) -> tuple[Session, str | None]: ...

    def cancel_session(  # pylint: disable=too-many-arguments
        self, session_id: str, *, agent_id: str, project_scope: str | None,
        summary: str, operation_key: str,
    ) -> tuple[Session, str | None]: ...

    def sessions_page(
        self, *, agent_id: str, project_scope: str | None,
        query: SessionQuery, cursor=None,
    ): ...


@runtime_checkable
class RunServiceInterface(Protocol):
    """Application-service contract for Run lifecycle and agent reads."""

    def start_run(  # pylint: disable=too-many-arguments
        self, session_id: str, *, agent_id: str, project_scope: str | None,
        objective: str, metadata: Mapping[str, Any], operation_key: str,
    ) -> tuple[Run, bool]: ...

    def get_run_for_agent(
        self, run_id: str, *, agent_id: str, project_scope: str | None,
    ) -> tuple[Run, str | None, str | None]: ...

    def complete_run(  # pylint: disable=too-many-arguments
        self, run_id: str, *, agent_id: str, project_scope: str | None,
        status: RunStatus, summary: str | None, operation_key: str,
    ) -> tuple[Run, str | None]: ...

    def runs_page(
        self, *, agent_id: str, project_scope: str | None,
        query: RunQuery, cursor=None,
    ): ...


@runtime_checkable
class ActionReadServiceInterface(Protocol):
    """Agent-owned Action read contract."""

    def actions_page(
        self, *, agent_id: str, project_scope: str | None,
        query: ActionQuery, cursor=None,
    ): ...


@runtime_checkable
class LifecycleServiceInterface(
    SessionServiceInterface, RunServiceInterface, ActionReadServiceInterface, Protocol,
):
    """Complete Session/Run/Action service dependency used by routes."""
