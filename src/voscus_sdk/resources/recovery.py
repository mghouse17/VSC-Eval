"""Typed client for dual-authenticated, read-evidence-only recovery operations."""

from __future__ import annotations

from typing import Mapping
from urllib.parse import urlencode

from voscus_sdk.identifiers import generate_idempotency_key
from voscus_sdk.models.recovery import RecoveryEvidenceObservation, RecoveryOperation
from voscus_sdk.resources.base import Resource

__all__ = ["RecoveryOperations"]


class RecoveryOperations(Resource):
    """List, inspect, reconcile, and evidence-resolve uncertain operations."""

    def list(self, *, status: str = "all", limit: int = 100,
             project_id: str | None = None) -> list[RecoveryOperation]:
        query = urlencode({"status": status, "limit": str(limit)})
        response = self._transport.request(
            "GET", f"/recovery/operations?{query}", project_id=self._scope(project_id),
        )
        body = response.body if isinstance(response.body, Mapping) else {}
        items = body.get("operations", [])
        if not isinstance(items, list):
            items = []
        meta = self._meta(response)
        return [RecoveryOperation.from_response(item, meta=meta) for item in items]

    def get(self, operation_ref: str, *, project_id: str | None = None) -> RecoveryOperation:
        response = self._transport.request(
            "GET", f"/recovery/operations/{operation_ref}",
            project_id=self._scope(project_id),
        )
        return RecoveryOperation.from_response(response.body, meta=self._meta(response))

    def reconcile(self, operation_ref: str, *, idempotency_key: str | None = None,
                  project_id: str | None = None) -> RecoveryOperation:
        response = self._transport.request(
            "POST", f"/recovery/operations/{operation_ref}/reconcile", json={},
            idempotency_key=idempotency_key or generate_idempotency_key(),
            project_id=self._scope(project_id),
        )
        return RecoveryOperation.from_response(response.body, meta=self._meta(response))

    def observe_evidence(
        self, operation_ref: str, *, project_id: str | None = None,
    ) -> RecoveryEvidenceObservation:
        """Request a fresh descriptor from the server-owned read verifier."""
        response = self._transport.request(
            "GET", f"/recovery/operations/{operation_ref}/evidence",
            project_id=self._scope(project_id),
        )
        return RecoveryEvidenceObservation.from_response(
            response.body, meta=self._meta(response),
        )

    def resolve(  # pylint: disable=too-many-arguments
        self, operation_ref: str, *, outcome: str, reason: str,
        evidence: Mapping[str, str], idempotency_key: str | None = None,
        project_id: str | None = None,
    ) -> RecoveryOperation:
        response = self._transport.request(
            "POST", f"/recovery/operations/{operation_ref}/resolve",
            json={"outcome": outcome, "reason": reason, "evidence": dict(evidence)},
            idempotency_key=idempotency_key or generate_idempotency_key(),
            project_id=self._scope(project_id),
        )
        return RecoveryOperation.from_response(response.body, meta=self._meta(response))

    def _scope(self, project_id: str | None) -> str | None:
        return project_id if project_id is not None else self._config.default_project_id
