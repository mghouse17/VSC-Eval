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
from voscus.github_gateway.recovery import (
    ATTRIBUTION_CLASSES,
    ATTRIBUTION_CORRELATED,
    GitHubStateEvidence,
)

__all__ = [
    "AutomaticRecoveryResult",
    "EvidenceInspectionError",
    "GitHubAutomaticRecovery",
]

_ACTOR_ID = "voscus-reconciler"
_HEX_64 = re.compile(r"^[0-9a-f]{64}$")

# Selection is a compatible-namespace invariant: a project SCOPE string is only
# ever compared to a scope, and a lifecycle project UUID only ever to a UUID.
# ``github_gateway_requests.project_id`` holds the authenticated scope; the
# ``executions``/``actions``/``sessions``/``runs`` ``project_id`` columns hold the
# canonical lifecycle UUID. ``resolved_project_grants`` (migration 038) is the
# canonical read-only bridge between them. It admits a row only when the agent
# grant and global key binding agree on the same durable Project.
#
# The project test is two explicit branches, not ``e.project_id IS p.project_id``
# with a fallback. ``NULL IS NULL`` is true in SQLite, so a bare disjunction lets
# an execution with a populated session but no project satisfy the first branch
# and bypass the lifecycle guard in the second. Requiring both operands NOT NULL
# in branch A confines every shape to exactly one branch:
#
#   A. linked   — execution project equals the UUID this (agent, scope) maps to.
#   B. unlinked — execution has no project, session or run at all.
#
# Anything else fails closed, including a gateway row scoped to one project whose
# execution lives in another, and a row migrated across 024 whose scope column
# was backfilled with a UUID (there is no bridge row keyed by a UUID). Such rows
# remain recoverable through the authenticated operator API.
#
# Foreign keys prove the referenced session and run exist, not that they agree,
# so both are joined and checked against the execution's project and the caller's
# principal and scope. ``owner_agent_id``/``project_scope`` use ``=`` rather than
# ``IS`` so a pre-026 or non-API lifecycle row fails closed. The action carries
# its own project, session and run, written independently of the execution's, so
# all three are compared for agreement.
_DUE_CANDIDATES_SQL = """
SELECT g.principal_id, g.project_id, g.idempotency_key,
       g.request_fingerprint, g.status, g.operation, g.repository,
       g.action_id, g.decision_id, g.approval_id, g.execution_id,
       g.safe_result_json, g.lease_owner, g.lease_expires_at, g.heartbeat_at,
       g.fencing_token, g.external_correlation_id,
       g.external_state_evidence_json
  FROM github_gateway_requests AS g
  JOIN executions AS e
    ON e.execution_id = g.execution_id AND e.action_id = g.action_id
  JOIN actions AS a
    ON a.action_id = g.action_id AND a.agent_id = g.principal_id
  LEFT JOIN resolved_project_grants AS p
    ON p.agent_id = g.principal_id AND p.project_key = g.project_id
  LEFT JOIN sessions AS s ON s.session_id = e.session_id
  LEFT JOIN runs AS r ON r.run_id = e.run_id
 WHERE g.status = 'unknown' AND e.status = 'unknown'
   AND a.project_id IS e.project_id
   AND a.session_id IS e.session_id
   AND a.run_id IS e.run_id
   AND ((e.project_id IS NOT NULL
         AND p.project_id IS NOT NULL
         AND e.project_id = p.project_id)
        OR (e.project_id IS NULL
            AND e.session_id IS NULL
            AND e.run_id IS NULL))
   AND (e.session_id IS NULL
        OR (s.project_id IS e.project_id
            AND s.owner_agent_id = g.principal_id
            AND s.project_scope = g.project_id))
   AND (e.run_id IS NULL
        OR (r.project_id IS e.project_id
            AND r.session_id = e.session_id
            AND r.owner_agent_id = g.principal_id
            AND r.project_scope = g.project_id))
   AND (e.last_reconciliation_attempt_at IS NULL
        OR julianday(e.last_reconciliation_attempt_at) <= julianday(?))
 ORDER BY COALESCE(e.last_reconciliation_attempt_at, e.created_at),
          g.updated_at, g.principal_id, g.project_id, g.idempotency_key
 LIMIT ?
"""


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
        """Return globally due rows only when all tenant/execution links agree.

        Eligibility is the compatible-namespace invariant documented on
        :data:`_DUE_CANDIDATES_SQL`: scope is compared only to scope and
        lifecycle UUID only to UUID, via the canonical resolved-grants view.
        """
        if limit < 1:
            return []
        cutoff = (now - self._retry_interval).isoformat()
        rows = self._conn.execute(_DUE_CANDIDATES_SQL, (cutoff, limit)).fetchall()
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
        # Automatic resolution requires attribution, not agreement. Anything
        # weaker than a server-owned correlation describes state that someone
        # else could equally have produced, so this path records what it saw and
        # leaves the decision to a named operator.
        if observation.attribution != ATTRIBUTION_CORRELATED:
            self._record_unresolved(
                row, now=now, request_id=request_id,
                verification="insufficient_attribution",
                attribution=observation.attribution,
            )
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
        if set(descriptor) != {
            "source", "reference", "observed_at", "digest", "attribution",
        }:
            return None
        limits = {"source": 80, "reference": 500, "observed_at": 80, "digest": 64,
                  "attribution": 32}
        for key, limit in limits.items():
            value = descriptor.get(key)
            if not isinstance(value, str) or not value or len(value) > limit:
                return None
        if descriptor["source"] != "github_api" or _HEX_64.fullmatch(
            descriptor["digest"]
        ) is None:
            return None
        if descriptor["attribution"] not in ATTRIBUTION_CLASSES:
            return None
        return descriptor

    def _record_unresolved(  # pylint: disable=too-many-arguments
        self, row: github_ledger.LedgerRow, *, now: datetime,
        request_id: str, verification: str, attribution: str | None = None,
    ) -> None:
        """Persist one safe attempt marker while leaving both states UNKNOWN.

        The classification is carried, not discarded: "the provider told us
        nothing" and "we saw the state and cannot attribute it" are different
        operational situations, and monitoring that cannot tell them apart will
        read a permanent, correct refusal as an outage.
        """
        evidence = {
            "source": "github_api",
            "verification": verification,
            "verified_by": self._verifier.verifier_id,
        }
        if attribution is not None:
            if attribution not in ATTRIBUTION_CLASSES:
                raise AssertionError("unknown attribution class")
            evidence["attribution"] = attribution
        ExecutionService(self._conn).reconcile_execution(
            row.execution_id,
            observed_outcome=ExecutionStatus.UNKNOWN,
            evidence=evidence,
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
