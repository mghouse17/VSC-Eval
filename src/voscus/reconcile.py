"""Recovery process for stranded operations (audit P1-06, P1-14).

Runs OUTSIDE the Flask process. ``create_app`` hard-fails on
``VOSCUS_WORKERS > 1`` and a background thread inside the web process would be a
second concurrent writer racing the compare-and-swap state machine on one
connection. A separate process contends at the SQLite level instead, which the
WAL + ``busy_timeout`` substrate makes safe.

A one-shot command is not automatic recovery, so this supports both:

    python -m voscus.reconcile --once           # operator, ad hoc
    python -m voscus.reconcile --loop --interval 30

The composed ``voscus-reconciler`` service runs the loop. Its healthcheck reads
the LAST SUCCESSFUL SWEEP time, not process liveness — a hung process that is
still "running" must fail the check.

What it does, and deliberately does not do
------------------------------------------
Lease expiry is the only signal that survives a crash which died before it could
write any status, which is why leases exist. For each ownerless active row:

* strictly BEFORE the execution claim  -> nothing was dispatched. Past its
  abandon deadline the row becomes ``abandoned`` (re-claimable); before that it
  is simply left for the next caller to fence and resume.
* at ``execution_claimed`` or later     -> the previous owner may already have
  dispatched. The row becomes ``unknown`` and waits for evidence.

It NEVER re-dispatches. Resolving an ``unknown`` requires operation-specific
desired-state evidence — a PR number and head SHA, a ref SHA, a path and blob
SHA — which is what ``external_state_evidence_json`` exists to carry. Absent a
resolver that can re-query that evidence, the row stays ``unknown`` for an
operator, which is the honest outcome rather than a guess. When the concrete
GitHub verifier is configured, the loop automatically checks execution-linked
GitHub UNKNOWN rows with fixed GETs, atomically resolves conclusive evidence,
and backoff-stamps inconclusive evidence for a later pass.
"""

from __future__ import annotations

import argparse
import logging
import sqlite3
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Sequence

from voscus.db.migration_runner import MigrationError, applied_versions
from voscus.db.execution_service import ExecutionService
from voscus.domain_model.common import ExecutionTransitionError
from voscus.db.operation_ledger import (
    LedgerStaleOwnerError,
    LedgerStatus,
    LedgerTransitionError,
    sweep_expired_leases,
    transition,
)
from voscus.db.store import append_audit_event, connect_db
from voscus.github_gateway.automatic_recovery import (
    EvidenceInspectionError,
    GitHubAutomaticRecovery,
)

__all__ = [
    "SweepResult",
    "Reconciler",
    "HEARTBEAT_TABLE",
    "REQUIRED_SCHEMA_VERSION",
    "main",
]

_log = logging.getLogger("voscus.reconcile")

# The reconciler is a designated NON-migrator. It waits for the web service to
# finish migrating rather than racing it, and refuses to operate against an
# older schema.
REQUIRED_SCHEMA_VERSION = "025_execution_leases"

HEARTBEAT_TABLE = "reconciler_heartbeat"

_TS_FORMAT = "%Y-%m-%d %H:%M:%S"


@dataclass
class SweepResult:  # pylint: disable=too-many-instance-attributes
    """What one sweep did. All counts, no content."""

    scanned: int = 0
    abandoned: int = 0
    marked_unknown: int = 0
    left_for_resume: int = 0
    conflicts: int = 0
    evidence_scanned: int = 0
    evidence_resolved: int = 0
    evidence_inconclusive: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def succeeded(self) -> bool:
        """Whether this sweep may be recorded as a successful run.

        A row-level database error means part of the sweep did not happen. A
        reconciler that failed every disposition but still stamped
        last_success_at would keep passing its healthcheck forever while
        recovering nothing — the health signal has to mean the work was done,
        not merely attempted.

        Conflicts are NOT failures: losing a compare-and-swap means another
        worker got there first, which is the mechanism working.
        """
        return not self.errors

    def as_dict(self) -> dict[str, object]:
        return {
            "scanned": self.scanned,
            "abandoned": self.abandoned,
            "marked_unknown": self.marked_unknown,
            "left_for_resume": self.left_for_resume,
            "conflicts": self.conflicts,
            "evidence_scanned": self.evidence_scanned,
            "evidence_resolved": self.evidence_resolved,
            "evidence_inconclusive": self.evidence_inconclusive,
            "errors": len(self.errors),
            "succeeded": self.succeeded,
        }


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _format_ts(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime(_TS_FORMAT)


def _parse_ts(value: str) -> datetime:
    return datetime.strptime(value, _TS_FORMAT).replace(tzinfo=timezone.utc)


class Reconciler:  # pylint: disable=too-many-instance-attributes
    """Sweeps stranded ledger rows and records its own liveness."""

    def __init__(  # pylint: disable=too-many-arguments
        self,
        conn: sqlite3.Connection,
        *,
        clock: Callable[[], datetime] = _now,
        batch_limit: int = 100,
        evidence_verifier=None,
        evidence_batch_limit: int = 100,
        evidence_retry_interval_seconds: float = 300,
    ) -> None:
        self._conn = conn
        self._clock = clock
        self._batch_limit = batch_limit
        self._evidence_batch_limit = evidence_batch_limit
        self._evidence_retry_interval_seconds = evidence_retry_interval_seconds
        self._evidence_failure_until: datetime | None = None
        self._automatic_recovery = (
            GitHubAutomaticRecovery(
                conn, evidence_verifier,
                retry_interval_seconds=evidence_retry_interval_seconds,
            )
            if evidence_verifier is not None else None
        )

    # -- schema gate -------------------------------------------------------
    def require_schema(self, version: str = REQUIRED_SCHEMA_VERSION) -> None:
        """Refuse to run against a schema older than this process expects."""
        if version not in applied_versions(self._conn):
            raise MigrationError(
                f"schema version {version!r} is not applied; the reconciler does "
                "not migrate and will not run against an older schema"
            )

    # -- liveness ----------------------------------------------------------
    def record_successful_sweep(self, result: SweepResult) -> None:
        """Stamp the last SUCCESSFUL sweep. The healthcheck reads this."""
        import json  # pylint: disable=import-outside-toplevel

        with self._conn:
            self._conn.execute(
                f"INSERT INTO {HEARTBEAT_TABLE} (id, last_success_at, last_result_json) "
                "VALUES (1, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET last_success_at = excluded.last_success_at, "
                "last_result_json = excluded.last_result_json",
                (_format_ts(self._clock()), json.dumps(result.as_dict())),
            )

    def last_successful_sweep(self) -> datetime | None:
        row = self._conn.execute(
            f"SELECT last_success_at FROM {HEARTBEAT_TABLE} WHERE id = 1"
        ).fetchone()
        if row is None or row[0] is None:
            return None
        return _parse_ts(row[0])

    def is_healthy(self, *, max_age_seconds: float) -> bool:
        """Health is a RECENT SUCCESSFUL SWEEP, not a running process.

        A hung process still exists; it just stops sweeping. Liveness alone
        would report it healthy forever.
        """
        last = self.last_successful_sweep()
        if last is None:
            return False
        return (self._clock() - last).total_seconds() <= max_age_seconds

    # -- the sweep ---------------------------------------------------------
    def sweep(self) -> SweepResult:
        """One pass over ownerless active rows."""
        now = self._clock()
        result = SweepResult()
        rows = sweep_expired_leases(self._conn, now=now, limit=self._batch_limit)
        result.scanned = len(rows)

        for row in rows:
            try:
                self._reconcile_row(row, now, result)
            except (LedgerStaleOwnerError, LedgerTransitionError) as exc:
                # Another process got there first. Benign: the point of the CAS.
                result.conflicts += 1
                _log.info(
                    "voscus.reconcile.conflict",
                    extra={"operation": row.operation, "reason": type(exc).__name__},
                )
            except sqlite3.Error as exc:
                result.errors.append(type(exc).__name__)
                _log.error(
                    "voscus.reconcile.row_failed",
                    extra={"operation": row.operation,
                           "exception_type": type(exc).__name__},
                )
        self._sweep_executions(now, result)
        self._sweep_unknown_evidence(now, result)
        return result

    def _sweep_unknown_evidence(self, now: datetime, result: SweepResult) -> None:
        """Automatically resolve due GitHub UNKNOWN rows using GET-only evidence."""
        recovery = self._automatic_recovery
        if recovery is None:
            return
        if (
            self._evidence_failure_until is not None
            and now < self._evidence_failure_until
        ):
            # Do not turn a known provider outage green merely because its
            # bounded retry is not due yet. The loop stays alive, but the last
            # successful-sweep heartbeat ages out until a read succeeds.
            result.errors.append("EvidenceRetryBackoff")
            return
        self._evidence_failure_until = None
        try:
            rows = recovery.due_candidates(now=now, limit=self._evidence_batch_limit)
        except sqlite3.Error as exc:
            result.errors.append(type(exc).__name__)
            return
        result.scanned += len(rows)
        result.evidence_scanned = len(rows)
        for row in rows:
            try:
                disposition = recovery.reconcile(row, now=now)
                if disposition.disposition == "resolved":
                    result.evidence_resolved += 1
                else:
                    result.evidence_inconclusive += 1
            except EvidenceInspectionError as exc:
                result.errors.append(type(exc).__name__)
                self._evidence_failure_until = now + timedelta(
                    seconds=self._evidence_retry_interval_seconds
                )
                _log.error(
                    "voscus.reconcile.evidence_provider_failed",
                    extra={"operation": row.operation},
                )
            except (ExecutionTransitionError, RuntimeError):
                # The candidate changed after its provider read. Its winner owns
                # the terminal state; this worker never retries the mutation.
                result.conflicts += 1
            except sqlite3.Error as exc:
                result.errors.append(type(exc).__name__)
                _log.error(
                    "voscus.reconcile.evidence_row_failed",
                    extra={"operation": row.operation,
                           "exception_type": type(exc).__name__},
                )

    def _sweep_executions(self, now: datetime, result: SweepResult) -> None:
        """Quarantine expired dispatched work; cancel expired pre-dispatch work."""
        remaining = max(0, self._batch_limit - result.scanned)
        if remaining == 0:
            return
        rows = self._conn.execute(
            "SELECT execution_id, status FROM executions WHERE "
            "(status = 'executing' AND (lease_owner IS NULL OR lease_expires_at IS NULL "
            "OR lease_expires_at <= ? OR execution_deadline_at <= ?)) OR "
            "(status = 'authorized' AND execution_deadline_at IS NOT NULL "
            "AND execution_deadline_at <= ?) ORDER BY created_at LIMIT ?",
            (now.isoformat(), now.isoformat(), now.isoformat(), remaining),
        ).fetchall()
        result.scanned += len(rows)
        service = ExecutionService(self._conn)
        for row in rows:
            try:
                if row["status"] == "executing":
                    service.mark_execution_unknown(
                        row["execution_id"], actor="voscus-reconciler",
                        request_id="execution-lease-sweep", now=now,
                    )
                    result.marked_unknown += 1
                else:
                    service.cancel_execution(
                        row["execution_id"], reason="execution_deadline_elapsed",
                        actor="voscus-reconciler",
                        request_id="execution-lease-sweep", now=now,
                    )
                    result.abandoned += 1
            except ExecutionTransitionError:
                result.conflicts += 1
            except sqlite3.Error as exc:
                result.errors.append(type(exc).__name__)

    def _reconcile_row(self, row, now: datetime, result: SweepResult) -> None:
        if row.may_resume_automatically():
            deadline = row.abandon_deadline
            if deadline is not None and _parse_ts(deadline) <= now:
                # Ownerless, past the deadline, and provably NOT dispatched.
                # `abandoned` (re-claimable), never `unknown`.
                with self._conn:
                    moved = transition(
                        self._conn, row, to_status=LedgerStatus.ABANDONED,
                        expected_fencing_token=row.fencing_token, now=now,
                    )
                    self._audit("operation_ledger_abandoned", moved, now)
                result.abandoned += 1
            else:
                # Still within its window: the next caller fences and resumes.
                result.left_for_resume += 1
            return

        # At or after the execution claim: the lost owner may already have
        # dispatched, so the only conservative answer is `unknown`. Never retry.
        with self._conn:
            moved = transition(
                self._conn, row, to_status=LedgerStatus.UNKNOWN,
                expected_fencing_token=row.fencing_token, now=now,
            )
            self._audit("operation_ledger_fenced", moved, now)
        result.marked_unknown += 1

    def _audit(self, event_type: str, row, now: datetime) -> None:
        append_audit_event(
            self._conn,
            event_type=event_type,
            actor_type="system",
            actor_id="voscus-reconciler",
            action_id=row.action_id,
            decision_id=row.decision_id,
            escalation_id=row.approval_id,
            execution_id=row.execution_id,
            metadata={
                "audit_schema_version": "1.0",
                "operation": row.operation,
                "status": row.status,
                "attempt_count": row.attempt_count,
                "fencing_token": row.fencing_token,
                "swept_at": _format_ts(now),
            },
        )

    # -- drivers -----------------------------------------------------------
    def run_once(self) -> SweepResult:
        """Sweep, and record success ONLY if the sweep actually succeeded.

        The healthcheck reads last_success_at, so recording it unconditionally
        would make a permanently failing reconciler permanently healthy.
        """
        result = self.sweep()
        if result.succeeded:
            self.record_successful_sweep(result)
        else:
            _log.error(
                "voscus.reconcile.sweep_failed",
                extra={"errors": len(result.errors), "scanned": result.scanned},
            )
        return result

    def run_loop(
        self,
        *,
        interval_seconds: float,
        max_iterations: int | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> list[SweepResult]:
        """Sweep repeatedly. ``max_iterations`` bounds it for tests."""
        results: list[SweepResult] = []
        iteration = 0
        while max_iterations is None or iteration < max_iterations:
            results.append(self.run_once())
            iteration += 1
            if max_iterations is not None and iteration >= max_iterations:
                break
            sleep(interval_seconds)
        return results


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m voscus.reconcile",
        description="Recover operations stranded by a lost owner or a crash.",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--once", action="store_true", help="run a single sweep")
    mode.add_argument("--loop", action="store_true", help="sweep continuously")
    mode.add_argument(
        "--health", action="store_true",
        help="exit 0 only if a sweep succeeded recently (container healthcheck)",
    )
    parser.add_argument("--db", default=None, metavar="PATH",
                        help="database path (default: $VOSCUS_DB_PATH)")
    parser.add_argument("--interval", type=float, default=30.0, metavar="SECONDS")
    parser.add_argument("--batch-limit", type=int, default=100, metavar="N")
    parser.add_argument("--evidence-batch-limit", type=int, default=100, metavar="N")
    parser.add_argument(
        "--evidence-retry-interval", type=float, default=300.0, metavar="SECONDS",
        help="minimum delay before rechecking inconclusive UNKNOWN evidence",
    )
    parser.add_argument(
        "--max-sweep-age", type=float, default=180.0, metavar="SECONDS",
        help="--health: fail if the last successful sweep is older than this",
    )
    parser.add_argument(
        "--wait-for-schema", type=float, default=120.0, metavar="SECONDS",
        help="how long to wait for the migrator before giving up",
    )
    return parser


def _resolve_db_path(explicit: str | None) -> str:
    if explicit:
        return explicit
    import os  # pylint: disable=import-outside-toplevel

    return os.getenv("VOSCUS_DB_PATH", str(Path("data") / "voscus.db"))


def _build_evidence_verifier():
    """Compose the same server-owned GitHub read boundary as the web service."""
    from voscus.config import Config  # pylint: disable=import-outside-toplevel
    from voscus.github_gateway.auth import GitHubCredential  # pylint: disable=import-outside-toplevel
    from voscus.github_gateway.client import GitHubClient  # pylint: disable=import-outside-toplevel
    from voscus.github_gateway.config import GitHubGatewayConfig  # pylint: disable=import-outside-toplevel
    from voscus.github_gateway.recovery import GitHubEvidenceVerifier  # pylint: disable=import-outside-toplevel
    from voscus.transport.httpx_transport import HttpxTransport  # pylint: disable=import-outside-toplevel

    if not (
        Config.VOSCUS_GITHUB_TOKEN
        and str(Config.VOSCUS_GITHUB_ALLOWED_REPOSITORIES).strip()
    ):
        return None, None
    config = GitHubGatewayConfig.from_config(Config)
    credential = GitHubCredential.from_config(Config)
    transport = HttpxTransport(
        timeout_seconds=config.timeout_seconds,
        max_response_bytes=config.max_response_bytes,
    )
    client = GitHubClient(credential, transport, config)
    return GitHubEvidenceVerifier(client, config), transport


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point. Returns a process exit code."""
    args = _build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    db_path = _resolve_db_path(args.db)

    conn = connect_db(db_path)
    recovery_transport = None
    try:
        reconciler = Reconciler(conn, batch_limit=args.batch_limit)

        if args.health:
            try:
                reconciler.require_schema()
            except MigrationError:
                print("schema-not-ready", flush=True)
                return 2
            healthy = reconciler.is_healthy(max_age_seconds=args.max_sweep_age)
            print("healthy" if healthy else "stale", flush=True)
            return 0 if healthy else 1

        deadline = time.monotonic() + args.wait_for_schema
        while True:
            try:
                reconciler.require_schema()
                break
            except MigrationError:
                if time.monotonic() >= deadline:
                    _log.error("voscus.reconcile.schema_not_ready")
                    return 2
                time.sleep(1.0)

        evidence_verifier, recovery_transport = _build_evidence_verifier()
        reconciler = Reconciler(
            conn,
            batch_limit=args.batch_limit,
            evidence_verifier=evidence_verifier,
            evidence_batch_limit=args.evidence_batch_limit,
            evidence_retry_interval_seconds=args.evidence_retry_interval,
        )

        if args.once:
            result = reconciler.run_once()
            _log.info("voscus.reconcile.sweep", extra=result.as_dict())
            print(result.as_dict(), flush=True)
            return 0

        while True:  # --loop
            result = reconciler.run_once()
            _log.info("voscus.reconcile.sweep", extra=result.as_dict())
            time.sleep(args.interval)
    finally:
        if recovery_transport is not None:
            recovery_transport.close()
        conn.close()


if __name__ == "__main__":  # pragma: no cover - process entry point
    sys.exit(main())
