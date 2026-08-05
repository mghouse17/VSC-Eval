"""Automatic, read-only reconciliation of ambiguous GitHub mutations.

This module is deliberately narrower than the authenticated operator API. It
can only inspect execution-linked GitHub UNKNOWN rows with the server-owned
read verifier, and can only record a conclusive observation. It never invokes
the mutation gateway and therefore has no redispatch path.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol

from voscus.db.execution_service import ExecutionService
from voscus.db.store import append_audit_event
from voscus.db.txn import owned_transaction
from voscus.domain_model.enums import ExecutionStatus
from voscus.github_gateway import idempotency as github_ledger
from voscus.github_gateway.recovery import GitHubStateEvidence

__all__ = [
    "AutomaticRecoveryResult",
    "EvidenceInspectionError",
    "GitHubAutomaticRecovery",
]

_ACTOR_ID = "voscus-reconciler"
_HEX_64 = re.compile(r"^[0-9a-f]{64}$")


class EvidenceInspectionError(RuntimeError):
    """The trusted read verifier could not query the provider."""


class _EvidenceInspector(Protocol):
    @property
    def verifier_id(self) -> str: ...

    def inspect(self, context: dict[str, object]) -> GitHubStateEvidence | None: ...


@dataclass(frozen=True)
class AutomaticRecoveryResult:
    """Disposition of one UNKNOWN candidate."""

    disposition: str
    outcome: str | None = None


class GitHubAutomaticRecovery:
    """Find and reconcile due GitHub UNKNOWN rows with bounded read evidence."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        verifier: _EvidenceInspector,
        *,
        retry_interval_seconds: float = 300,
    ) -> None:
        if not math.isfinite(retry_interval_seconds) or retry_interval_seconds < 0:
            raise ValueError("retry_interval_seconds must be finite and non-negative")
        verifier_id = verifier.verifier_id
        if (
            not isinstance(verifier_id, str) or not verifier_id.strip()
            or len(verifier_id) > 100
        ):
            raise ValueError("evidence verifier identity is invalid")
        self._conn = conn
        self._verifier = verifier
        self._retry_interval = timedelta(seconds=retry_interval_seconds)

    def due_candidates(self, *, now: datetime, limit: int) -> list[github_ledger.LedgerRow]:
        """Return globally due rows only when all tenant/execution links agree."""
        if limit < 1:
            return []
        cutoff = (now - self._retry_interval).isoformat()
        rows = self._conn.execute(
            "SELECT g.principal_id, g.project_id, g.idempotency_key, "
            "g.request_fingerprint, g.status, g.operation, g.repository, "
            "g.action_id, g.decision_id, g.approval_id, g.execution_id, "
            "g.safe_result_json, g.lease_owner, g.lease_expires_at, g.heartbeat_at, "
            "g.fencing_token, g.external_correlation_id, "
            "g.external_state_evidence_json "
            "FROM github_gateway_requests AS g "
            "JOIN executions AS e ON e.execution_id = g.execution_id "
            "AND e.action_id = g.action_id "
            "JOIN actions AS a ON a.action_id = g.action_id "
            "AND a.agent_id = g.principal_id "
            "WHERE g.status = 'unknown' AND e.status = 'unknown' "
            "AND COALESCE(e.project_id, '__default__') = g.project_id "
            "AND COALESCE(a.project_id, '__default__') = g.project_id "
            "AND (e.last_reconciliation_attempt_at IS NULL "
            "OR julianday(e.last_reconciliation_attempt_at) <= julianday(?)) "
            "ORDER BY COALESCE(e.last_reconciliation_attempt_at, e.created_at), "
            "g.updated_at, g.principal_id, g.project_id, g.idempotency_key LIMIT ?",
            (cutoff, limit),
        ).fetchall()
        return [github_ledger.LedgerRow(*row) for row in rows]

    def reconcile(self, row: github_ledger.LedgerRow, *, now: datetime) -> AutomaticRecoveryResult:
        """Inspect once, then resolve atomically or preserve UNKNOWN."""
        if row.status != "unknown" or row.execution_id is None:
            raise RuntimeError("GitHub recovery candidate is no longer eligible")
        context = self._context(row)
        request_id = self._request_id(row, now)
        try:
            observation = self._verifier.inspect(context)
        except Exception as exc:  # pylint: disable=broad-except
            # Stamp the attempt so a provider outage observes the same bounded
            # retry interval as an inconclusive response. The exception text is
            # intentionally neither persisted nor logged.
            self._record_unresolved(row, now=now, request_id=request_id,
                                    verification="provider_error")
            raise EvidenceInspectionError("GitHub evidence inspection failed") from exc
        if observation is not None and not isinstance(observation, GitHubStateEvidence):
            self._record_unresolved(row, now=now, request_id=request_id,
                                    verification="provider_error")
            raise EvidenceInspectionError("GitHub evidence inspection was malformed")
        if observation is None or observation.outcome not in {"succeeded", "failed"}:
            self._record_unresolved(row, now=now, request_id=request_id,
                                    verification="inconclusive")
            return AutomaticRecoveryResult("inconclusive")

        descriptor = self._safe_descriptor(observation)
        if descriptor is None:
            self._record_unresolved(row, now=now, request_id=request_id,
                                    verification="provider_error")
            raise EvidenceInspectionError("GitHub evidence descriptor was malformed")
        outcome = observation.outcome
        observed_status = (
            ExecutionStatus.SUCCEEDED if outcome == "succeeded" else ExecutionStatus.FAILED
        )
        safe_evidence = {
            **descriptor,
            "verified_by": self._verifier.verifier_id,
            "reconciliation_mode": "automatic",
        }
        with owned_transaction(self._conn):
            current = github_ledger.load(self._conn, row.identity)
            if (
                current is None or current.status != "unknown"
                or current.fencing_token != row.fencing_token
                or current.execution_id != row.execution_id
            ):
                raise RuntimeError("GitHub recovery candidate changed after inspection")
            service = ExecutionService(self._conn)
            service.reconcile_execution(
                row.execution_id,
                observed_outcome=observed_status,
                result_summary=(
                    "Resolved from server-verified provider evidence"
                    if observed_status is ExecutionStatus.SUCCEEDED else None
                ),
                result_reference=(
                    observation.reference
                    if observed_status is ExecutionStatus.SUCCEEDED else None
                ),
                failure_code=(
                    "provider_evidence_resolution"
                    if observed_status is ExecutionStatus.FAILED else None
                ),
                failure_summary=(
                    "Resolved from server-verified provider evidence"
                    if observed_status is ExecutionStatus.FAILED else None
                ),
                evidence=safe_evidence,
                actor=_ACTOR_ID,
                request_id=request_id,
                now=now,
            )
            github_ledger.update(
                self._conn,
                row.identity,
                status=outcome,
                external_state_evidence_json=json.dumps(
                    safe_evidence, sort_keys=True, separators=(",", ":")
                ),
                expected_fencing_token=row.fencing_token,
            )
            moved = github_ledger.load(self._conn, row.identity)
            if moved is None:
                raise RuntimeError("GitHub recovery row disappeared")
            self._audit_resolution(moved, safe_evidence, request_id)
        return AutomaticRecoveryResult("resolved", outcome)

    @staticmethod
    def _safe_descriptor(observation: GitHubStateEvidence) -> dict[str, str] | None:
        descriptor = observation.descriptor()
        if set(descriptor) != {"source", "reference", "observed_at", "digest"}:
            return None
        limits = {"source": 80, "reference": 500, "observed_at": 80, "digest": 64}
        for key, limit in limits.items():
            value = descriptor.get(key)
            if not isinstance(value, str) or not value or len(value) > limit:
                return None
        if descriptor["source"] != "github_api" or _HEX_64.fullmatch(
            descriptor["digest"]
        ) is None:
            return None
        return descriptor

    def _record_unresolved(
        self, row: github_ledger.LedgerRow, *, now: datetime,
        request_id: str, verification: str,
    ) -> None:
        """Persist one safe attempt marker while leaving both states UNKNOWN."""
        ExecutionService(self._conn).reconcile_execution(
            row.execution_id,
            observed_outcome=ExecutionStatus.UNKNOWN,
            evidence={
                "source": "github_api",
                "verification": verification,
                "verified_by": self._verifier.verifier_id,
            },
            actor=_ACTOR_ID,
            request_id=request_id,
            now=now,
        )

    @staticmethod
    def _context(row: github_ledger.LedgerRow) -> dict[str, object]:
        return {
            "operation_ref": github_ledger.recovery_reference(row),
            "ledger_source": "github",
            "principal_id": row.principal_id,
            "project_id": row.project_id,
            "operation": f"github.{row.operation}",
            "repository": row.repository,
            "proposed_outcome": None,
            "external_correlation_id": row.external_correlation_id,
            "desired_state": row.external_state_evidence,
        }

    @staticmethod
    def _request_id(row: github_ledger.LedgerRow, now: datetime) -> str:
        material = "\0".join((
            row.principal_id, row.project_id, row.idempotency_key, now.isoformat()
        )).encode("utf-8")
        return "auto-reconcile-" + hashlib.sha256(material).hexdigest()[:32]

    def _audit_resolution(
        self,
        row: github_ledger.LedgerRow,
        evidence: dict[str, str],
        request_id: str,
    ) -> None:
        append_audit_event(
            self._conn,
            event_type="operation_ledger_responded",
            actor_type="system",
            actor_id=_ACTOR_ID,
            action_id=row.action_id,
            decision_id=row.decision_id,
            escalation_id=row.approval_id,
            execution_id=row.execution_id,
            metadata={
                "audit_schema_version": "1.0",
                "operation": f"github.{row.operation}",
                "operation_key_sha256": hashlib.sha256(
                    row.idempotency_key.encode("utf-8")
                ).hexdigest(),
                "principal_id": row.principal_id,
                "project_scope": row.project_id,
                "status": row.status,
                "fencing_token": row.fencing_token,
                "request_id": request_id,
                "recovery_source": "github_gateway",
                "reconciliation_evidence": evidence,
                "reconciliation_mode": "automatic",
            },
        )
