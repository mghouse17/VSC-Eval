"""Typed safe projections returned by the authenticated recovery API."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.models.common import ResponseMeta, as_mapping

__all__ = ["RecoveryOperation", "RecoveryEvidenceObservation"]


@dataclass(frozen=True, slots=True)
class RecoveryEvidenceObservation:
    """Fresh bounded evidence produced by a server-owned read verifier."""

    operation_ref: str
    outcome: str
    evidence: Mapping[str, str]
    meta: ResponseMeta

    @classmethod
    def from_response(
        cls, body: Any, *, meta: ResponseMeta,
    ) -> "RecoveryEvidenceObservation":
        data = as_mapping(body, field="recovery evidence")
        operation_ref = data.get("operation_ref")
        outcome = data.get("outcome")
        evidence = data.get("evidence")
        if not isinstance(operation_ref, str) or not operation_ref:
            raise VoscusValidationError("operation_ref must be a non-empty string")
        if outcome not in {"succeeded", "failed"}:
            raise VoscusValidationError("outcome must be succeeded or failed")
        # ``attribution`` says how strongly the observation ties the remote state
        # to the operation. An operator needs it to judge what they are being
        # asked to accept, so it is part of the bounded descriptor rather than
        # something the server keeps to itself.
        if not isinstance(evidence, Mapping) or set(evidence) != {
            "source", "reference", "observed_at", "digest", "attribution",
        }:
            raise VoscusValidationError("evidence must be a bounded descriptor")
        if not all(isinstance(value, str) and value for value in evidence.values()):
            raise VoscusValidationError("evidence values must be non-empty strings")
        return cls(
            operation_ref=operation_ref, outcome=outcome,
            evidence=dict(evidence), meta=meta,
        )


@dataclass(frozen=True, slots=True)
class RecoveryOperation:  # pylint: disable=too-many-instance-attributes
    """One principal/project-scoped uncertain or stuck operation."""

    operation_ref: str
    kind: str
    principal_id: str
    # The ledger's project column holds a caller-facing project KEY, not a
    # durable project_id — recovery.py's own _project_link_is_compatible exists
    # precisely because the two were once compared to each other. Named for
    # what it carries. Contrast Approval.project_id and Execution.project_id,
    # which really are durable UUIDs and keep that name.
    project_key: str
    operation: str
    status: str
    action_id: str | None
    decision_id: str | None
    approval_id: str | None
    execution_id: str | None
    external_correlation_id: str | None
    external_state_evidence: Mapping[str, Any] | None
    meta: ResponseMeta

    @classmethod
    def from_response(cls, body: Any, *, meta: ResponseMeta) -> "RecoveryOperation":
        data = as_mapping(body, field="recovery operation")
        for key in ("operation_ref", "kind", "principal_id", "project_id",
                    "operation", "status"):  # wire name stays project_id
            if not isinstance(data.get(key), str) or not data[key]:
                raise VoscusValidationError(f"{key} must be a non-empty string")
        evidence = data.get("external_state_evidence")
        if evidence is not None and not isinstance(evidence, Mapping):
            raise VoscusValidationError("external_state_evidence must be an object or null")
        return cls(
            operation_ref=data["operation_ref"], kind=data["kind"],
            principal_id=data["principal_id"], project_key=data["project_id"],
            operation=data["operation"], status=data["status"],
            action_id=data.get("action_id"), decision_id=data.get("decision_id"),
            approval_id=data.get("approval_id"), execution_id=data.get("execution_id"),
            external_correlation_id=data.get("external_correlation_id"),
            external_state_evidence=(dict(evidence) if evidence is not None else None),
            meta=meta,
        )
