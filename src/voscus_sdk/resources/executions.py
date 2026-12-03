"""Executions resource.

Maps each execution lifecycle operation to its REST endpoint:

- ``create``   -> ``POST /actions/{action_id}/executions``   (live)
- ``get``      -> ``GET  /executions/{execution_id}``          (live)
- transitions  -> ``PATCH /executions/{execution_id}`` with a ``transition`` verb
  (``authorize``/``start``/``complete``/``fail``/``cancel``/``confirm_cancelled``/
  ``mark_timed_out``/``mark_unknown``)                               (live)
- ``retry``    -> ``POST /executions/{execution_id}/retry``          (live)

Two high-level helpers compose these primitives:

- ``report_started`` -> ``create`` → ``authorize`` → ``claim`` → ``start`` (returns the
  server-confirmed EXECUTING execution; never fabricated). There is **no rollback**
  on partial progress; any partial state is server-visible and resolved via the
  canonical lifecycle.
- ``report_result`` -> dispatches a terminal ``ExecutionStatus`` to the matching
  transition (SUCCEEDED→complete, FAILED→fail, CANCELLED→confirm_cancelled,
  TIMED_OUT→mark_timed_out, UNKNOWN→mark_unknown).

Execution *state* is never computed locally — the SDK only serializes intent and
parses the server's result. Callers must create and retain the idempotency key for
``create``, ``report_started``, and ``retry`` so an application-level retry reuses
the same logical-operation identity. Transition ``PATCH``es remain CAS-protected
but are not key-deduplicated; their transport keys are generated when omitted.
See the support matrix and route limitations in ``src/voscus_sdk/README.md``.
"""

from __future__ import annotations

import hashlib
from dataclasses import replace
from typing import Any, Mapping

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.identifiers import (
    generate_idempotency_key,
    path_segment,
    require_idempotency_key,
)
from voscus_sdk.models.executions import (
    REPORTABLE_EXECUTION_STATUSES,
    Execution,
    ExecutionCreateRequest,
    ExecutionLease,
    ExecutionResultRequest,
    ExecutionStatus,
)
from voscus_sdk.resources.base import Resource

__all__ = ["Executions"]

# Reserved metadata key for the caller's external execution reference (there is no
# first-class execution field for it).
_EXTERNAL_EXECUTION_ID_KEY = "external_execution_id"

# Terminal ExecutionStatus -> the PATCH transition verb report_result dispatches to.
_RESULT_TRANSITIONS: dict[ExecutionStatus, str] = {
    ExecutionStatus.SUCCEEDED: "complete",
    ExecutionStatus.FAILED: "fail",
    ExecutionStatus.CANCELLED: "confirm_cancelled",
    ExecutionStatus.TIMED_OUT: "mark_timed_out",
    ExecutionStatus.UNKNOWN: "mark_unknown",
}


def _merge_external_execution_id(
    metadata: Mapping[str, Any] | None, external_execution_id: str | None
) -> dict[str, Any]:
    """Return a COPY of ``metadata`` with ``external_execution_id`` merged in.

    Never mutates the caller's mapping. If the caller's metadata already carries the
    reserved key, a matching value is accepted and a differing value raises
    :class:`VoscusValidationError` (before any HTTP) — never a silent overwrite.
    """
    merged = dict(metadata or {})
    if external_execution_id is not None:
        existing = merged.get(_EXTERNAL_EXECUTION_ID_KEY)
        if existing is not None and existing != external_execution_id:
            raise VoscusValidationError(
                "metadata already contains a different 'external_execution_id'"
            )
        merged[_EXTERNAL_EXECUTION_ID_KEY] = external_execution_id
    return merged


def _put(target: dict[str, Any], key: str, value: Any) -> None:
    if value is not None:
        target[key] = value


class Executions(Resource):
    """Client for the live execution lifecycle and worker-lease endpoints."""

    def create(
        self,
        action_id: str,
        request: ExecutionCreateRequest,
        *,
        idempotency_key: str,
    ) -> Execution:
        """Create an Execution — ``POST /actions/{id}/executions`` (live route)."""
        payload = request.to_payload()
        # The client default is a caller-facing project KEY; this body field is
        # a durable project_id that the server validates against the action's
        # own Project (404 project_not_found otherwise). Injecting the key here
        # produced a request that could only fail, so it is not injected: a
        # caller who wants to set it passes a real project_id on the request.
        response = self._transport.request(
            "POST",
            f"/actions/{path_segment(action_id, field='action_id')}/executions",
            json=payload,
            idempotency_key=require_idempotency_key(idempotency_key),
        )
        return self._parse_model(Execution, response)

    def get(self, execution_id: str) -> Execution:
        """Fetch an Execution — ``GET /executions/{id}`` (live route)."""
        response = self._transport.request(
            "GET", f"/executions/{path_segment(execution_id, field='execution_id')}",
        )
        return self._parse_model(Execution, response)

    def authorize(self, execution_id: str, *, idempotency_key: str | None = None) -> Execution:
        """Authorize a PENDING execution (live route)."""
        return self._transition(execution_id, "authorize", {}, idempotency_key)

    def claim(self, execution_id: str, *, lease_owner: str) -> ExecutionLease:
        """Claim an AUTHORIZED execution for one remote worker."""
        response = self._transport.request(
            "POST", f"/executions/{path_segment(execution_id, field='execution_id')}/lease",
            json={"lease_owner": lease_owner},
        )
        return self._parse_model(ExecutionLease, response)

    def heartbeat(self, lease: ExecutionLease) -> ExecutionLease:
        """Renew a live lease without changing its fencing token."""
        response = self._transport.request(
            "POST",
            f"/executions/{path_segment(lease.execution_id, field='execution_id')}"
            "/lease/heartbeat",
            json={"lease": lease.to_reference()},
        )
        return self._parse_model(ExecutionLease, response)

    def start(
        self, execution_id: str, *, lease: ExecutionLease,
        idempotency_key: str | None = None,
    ) -> Execution:
        """Mark an AUTHORIZED execution as EXECUTING (live route)."""
        execution = self._transition(
            execution_id, "start", {}, idempotency_key, lease=lease,
        )
        return replace(execution, lease=lease)

    def complete(
        self,
        execution_id: str,
        result: ExecutionResultRequest,
        *,
        lease: ExecutionLease,
        idempotency_key: str | None = None,
    ) -> Execution:
        """Report a successful terminal outcome (live route)."""
        return self._transition(
            execution_id, "complete", result.to_payload(), idempotency_key, lease=lease,
        )

    def fail(  # pylint: disable=too-many-arguments
        self,
        execution_id: str,
        *,
        lease: ExecutionLease,
        failure_code: str | None = None,
        failure_summary: str | None = None,
        idempotency_key: str | None = None,
    ) -> Execution:
        """Report a failed terminal outcome (live route)."""
        result = ExecutionResultRequest(
            succeeded=False, failure_code=failure_code, failure_summary=failure_summary
        )
        return self._transition(
            execution_id, "fail", result.to_payload(), idempotency_key, lease=lease,
        )

    def cancel(
        self,
        execution_id: str,
        *,
        cancellation_reason: str | None = None,
        idempotency_key: str | None = None,
    ) -> Execution:
        """Confirm a cancellation (live route)."""
        body: dict[str, Any] = {}
        if cancellation_reason is not None:
            body["cancellation_reason"] = cancellation_reason
        return self._transition(execution_id, "cancel", body, idempotency_key)

    def confirm_cancelled(
        self,
        execution_id: str,
        *,
        lease: ExecutionLease,
        cancellation_reason: str | None = None,
        idempotency_key: str | None = None,
    ) -> Execution:
        """Confirm cancellation of an EXECUTING execution (live server route).

        Distinct from :meth:`cancel` (which requests cancellation of a PENDING/
        AUTHORIZED execution); this reports a confirmed terminal CANCELLED outcome.
        """
        body: dict[str, Any] = {}
        _put(body, "cancellation_reason", cancellation_reason)
        return self._transition(
            execution_id, "confirm_cancelled", body, idempotency_key, lease=lease,
        )

    def mark_timed_out(
        self, execution_id: str, *, lease: ExecutionLease,
        idempotency_key: str | None = None,
    ) -> Execution:
        """Report an EXECUTING execution as TIMED_OUT (live route)."""
        return self._transition(
            execution_id, "mark_timed_out", {}, idempotency_key, lease=lease,
        )

    def mark_unknown(
        self, execution_id: str, *, lease: ExecutionLease,
        idempotency_key: str | None = None,
    ) -> Execution:
        """Report an EXECUTING execution as UNKNOWN (live route)."""
        return self._transition(
            execution_id, "mark_unknown", {}, idempotency_key, lease=lease,
        )

    def report_started(  # pylint: disable=too-many-arguments
        self,
        *,
        action_id: str,
        decision_id: str,
        executor_type: str,
        executor_id: str,
        approval_id: str | None = None,
        external_execution_id: str | None = None,
        metadata: Mapping[str, Any] | None = None,
        idempotency_key: str,
    ) -> Execution:
        """Report that an execution has started — composes create→authorize→start.

        Returns the **server-confirmed** EXECUTING execution (state always from the
        server; the SDK never fabricates it). ``external_execution_id`` is merged into
        ``metadata`` under the reserved key (copy-on-merge; a conflicting existing
        value raises before any HTTP). ``approval_id`` is transmitted when supplied and
        left to the server to enforce for ESCALATE — the SDK never fabricates it.

        **No rollback:** if authorize or start fails after create, the SDK does not
        undo prior steps; any partial progress is server-visible and resolved via the
        canonical execution lifecycle.
        """
        idempotency_key = require_idempotency_key(idempotency_key)
        merged_metadata = _merge_external_execution_id(metadata, external_execution_id)
        request = ExecutionCreateRequest(
            executor_type=executor_type,
            executor_id=executor_id,
            decision_id=decision_id,
            approval_id=approval_id,
            metadata=merged_metadata,
        )
        # idempotency_key seeds the create step; authorize/start use their own keys.
        execution = self.create(action_id, request, idempotency_key=idempotency_key)
        execution = self.authorize(execution.execution_id)
        owner_digest = hashlib.sha256(
            f"{executor_type}:{executor_id}".encode("utf-8")
        ).hexdigest()
        lease = self.claim(execution.execution_id, lease_owner=f"sdk:{owner_digest}")
        execution = self.start(execution.execution_id, lease=lease)
        return execution

    def report_result(  # pylint: disable=too-many-arguments
        self,
        execution_id: str,
        *,
        lease: ExecutionLease,
        status: ExecutionStatus,
        result_summary: str | None = None,
        result_reference: str | None = None,
        failure_code: str | None = None,
        failure_summary: str | None = None,
        cancellation_reason: str | None = None,
        evidence: Mapping[str, Any] | None = None,
        result_metadata: Mapping[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> Execution:
        """Report a terminal execution outcome; dispatch by ``status``.

        ``status`` must be a **reportable** ``ExecutionStatus`` — one of
        SUCCEEDED/FAILED/CANCELLED/TIMED_OUT/UNKNOWN — any other (or non-member)
        value raises :class:`VoscusValidationError` **before any network call**. A
        FAILED result requires ``failure_code``. Dispatch → the matching transition
        (SUCCEEDED→complete, FAILED→fail, CANCELLED→confirm_cancelled,
        TIMED_OUT→mark_timed_out, UNKNOWN→mark_unknown). ``evidence`` →
        ``observed_effects``; ``result_metadata`` → ``metadata`` (the latter is not
        stored server-side for terminal transitions today — see the SDK README route
        limitations). Returned state is always the server's.
        """
        if not isinstance(status, ExecutionStatus):
            raise VoscusValidationError("status must be an ExecutionStatus member")
        if status not in REPORTABLE_EXECUTION_STATUSES:
            allowed = ", ".join(sorted(s.value for s in REPORTABLE_EXECUTION_STATUSES))
            raise VoscusValidationError(f"status must be one of: {allowed}")
        if status is ExecutionStatus.FAILED and not failure_code:
            raise VoscusValidationError("a FAILED result requires a failure_code")

        extra: dict[str, Any] = {}
        if status is ExecutionStatus.SUCCEEDED:
            _put(extra, "result_summary", result_summary)
            _put(extra, "result_reference", result_reference)
        elif status is ExecutionStatus.FAILED:
            _put(extra, "failure_code", failure_code)
            _put(extra, "failure_summary", failure_summary)
        elif status is ExecutionStatus.CANCELLED:
            _put(extra, "cancellation_reason", cancellation_reason)
        if evidence is not None:
            extra["observed_effects"] = dict(evidence)
        if result_metadata is not None:
            extra["metadata"] = dict(result_metadata)
        return self._transition(
            execution_id, _RESULT_TRANSITIONS[status], extra, idempotency_key,
            lease=lease,
        )

    def retry(self, execution_id: str, *, idempotency_key: str) -> Execution:
        """Seed a new Execution from a FAILED/CANCELLED one (live server route)."""
        response = self._transport.request(
            "POST",
            f"/executions/{path_segment(execution_id, field='execution_id')}/retry",
            json={},
            idempotency_key=require_idempotency_key(idempotency_key),
        )
        return self._parse_model(Execution, response)

    def _transition(  # pylint: disable=too-many-arguments
        self,
        execution_id: str,
        transition: str,
        extra: Mapping[str, Any],
        idempotency_key: str | None,
        *,
        lease: ExecutionLease | None = None,
    ) -> Execution:
        payload: dict[str, Any] = {"transition": transition}
        payload.update(extra)
        if lease is not None:
            if lease.execution_id != execution_id:
                raise VoscusValidationError("execution lease belongs to another execution")
            payload["lease"] = lease.to_reference()
        response = self._transport.request(
            "PATCH",
            f"/executions/{path_segment(execution_id, field='execution_id')}",
            json=payload,
            idempotency_key=idempotency_key or generate_idempotency_key(),
        )
        return self._parse_model(Execution, response)
