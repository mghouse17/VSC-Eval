"""Typed client for dual-authenticated, read-evidence-only recovery operations."""

from __future__ import annotations

from typing import Mapping
from urllib.parse import urlencode

from voscus_sdk.identifiers import generate_idempotency_key, path_segment
from voscus_sdk.models.recovery import RecoveryEvidenceObservation, RecoveryOperation
from voscus_sdk.resources.base import Resource

__all__ = ["RecoveryOperations"]


class RecoveryOperations(Resource):
    """List, inspect, reconcile, and evidence-resolve uncertain operations."""

    def list(self, *, status: str = "all", limit: int = 100,
             project_key: str | None = None,
             project_id: str | None = None) -> list[RecoveryOperation]:
        query = urlencode({"status": status, "limit": str(limit)})
        response = self._transport.request(
            "GET", f"/recovery/operations?{query}",
            project_key=self._project_key(project_key, project_id),
        )
        return self._parse_list(RecoveryOperation, response, envelope="operations")

    def get(self, operation_ref: str, *, project_key: str | None = None,
            project_id: str | None = None) -> RecoveryOperation:
        response = self._transport.request(
            "GET", f"/recovery/operations/{path_segment(operation_ref, field='operation_ref')}",
            project_key=self._project_key(project_key, project_id),
        )
        return self._parse_model(RecoveryOperation, response)

    def reconcile(self, operation_ref: str, *, idempotency_key: str | None = None,
                  project_key: str | None = None,
                  project_id: str | None = None) -> RecoveryOperation:
        response = self._transport.request(
            "POST",
            f"/recovery/operations/{path_segment(operation_ref, field='operation_ref')}/reconcile",
            json={},
            idempotency_key=idempotency_key or generate_idempotency_key(),
            project_key=self._project_key(project_key, project_id),
        )
        return self._parse_model(RecoveryOperation, response)

    def observe_evidence(
        self, operation_ref: str, *, project_key: str | None = None,
        project_id: str | None = None,
    ) -> RecoveryEvidenceObservation:
        """Request a fresh descriptor from the server-owned read verifier."""
        response = self._transport.request(
            "GET",
            f"/recovery/operations/{path_segment(operation_ref, field='operation_ref')}/evidence",
            project_key=self._project_key(project_key, project_id),
        )
        return self._parse_model(RecoveryEvidenceObservation, response)

    def resolve(  # pylint: disable=too-many-arguments
        self, operation_ref: str, *, outcome: str, reason: str,
        evidence: Mapping[str, str], idempotency_key: str | None = None,
        project_key: str | None = None,
        project_id: str | None = None,
    ) -> RecoveryOperation:
        response = self._transport.request(
            "POST",
            f"/recovery/operations/{path_segment(operation_ref, field='operation_ref')}/resolve",
            json={"outcome": outcome, "reason": reason, "evidence": dict(evidence)},
            idempotency_key=idempotency_key or generate_idempotency_key(),
            project_key=self._project_key(project_key, project_id),
        )
        return self._parse_model(RecoveryOperation, response)
