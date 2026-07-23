"""Executions resource — client contract complete, **server route pending**.

Maps each execution lifecycle operation to its *intended* REST endpoint:

- ``create``   -> ``POST /actions/{action_id}/executions``
- ``get``      -> ``GET  /executions/{execution_id}``
- transitions  -> ``PATCH /executions/{execution_id}`` with a ``transition`` verb
  (``authorize``/``start``/``complete``/``fail``/``cancel``/``confirm_cancelled``/
  ``mark_timed_out``/``mark_unknown``/``reconcile``)
- ``retry``    -> ``POST /executions/{execution_id}/retry``

Two high-level helpers compose these primitives:

- ``report_started`` -> ``create`` → ``authorize`` → ``start`` (returns the
  server-confirmed EXECUTING execution; never fabricated). Pending-route guarantee:
  the SDK only constructs/sends the requests and maps responses — server-side keyed
  create dedup, CAS transitions, repeated-target-state, and stale-state behavior are
  FUTURE server contracts. There is **no rollback** on partial progress.
- ``report_result`` -> dispatches a terminal ``ExecutionStatus`` to the matching
  transition (SUCCEEDED→complete, FAILED→fail, CANCELLED→confirm_cancelled,
  TIMED_OUT→mark_timed_out, UNKNOWN→mark_unknown).

None of these routes exist on today's server, so live calls return ``404`` and
raise :class:`~voscus_sdk.exceptions.VoscusNotFoundError`. Execution *state* is
never computed locally — the SDK only serializes intent and parses the server's
result. All mutating calls carry an idempotency key (auto-generated when the
caller does not supply one) so they are safely retryable. See the support matrix
in ``src/voscus_sdk/README.md``.
"""

from __future__ import annotations

from typing import Any, Mapping

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.identifiers import generate_idempotency_key
from voscus_sdk.models.executions import (
    REPORTABLE_EXECUTION_STATUSES,
    Execution,
    ExecutionCreateRequest,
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
    """Client for the (future) executions endpoints.

    Requires a future server route — see module docstring.
    """

    def create(
        self,
        action_id: str,
        request: ExecutionCreateRequest,
        *,
        idempotency_key: str | None = None,
    ) -> Execution:
        """Create an Execution — ``POST /actions/{id}/executions`` (future route)."""
        payload = request.to_payload()
        if "project_id" not in payload and self._config.default_project_id is not None:
            payload["project_id"] = self._config.default_project_id
        response = self._transport.request(
            "POST",
            f"/actions/{action_id}/executions",
            json=payload,
            idempotency_key=idempotency_key or generate_idempotency_key(),
        )
        return Execution.from_response(response.body, meta=self._meta(response))

    def get(self, execution_id: str) -> Execution:
        """Fetch an Execution — ``GET /executions/{id}`` (future server route)."""
        response = self._transport.request("GET", f"/executions/{execution_id}")
        return Execution.from_response(response.body, meta=self._meta(response))

    def authorize(self, execution_id: str, *, idempotency_key: str | None = None) -> Execution:
        """Authorize a PENDING execution (future server route)."""
        return self._transition(execution_id, "authorize", {}, idempotency_key)

    def start(self, execution_id: str, *, idempotency_key: str | None = None) -> Execution:
        """Mark an AUTHORIZED execution as EXECUTING (future server route)."""
        return self._transition(execution_id, "start", {}, idempotency_key)

    def complete(
        self,
        execution_id: str,
        result: ExecutionResultRequest,
        *,
        idempotency_key: str | None = None,
    ) -> Execution:
        """Report a successful terminal outcome (future server route)."""
        return self._transition(execution_id, "complete", result.to_payload(), idempotency_key)

    def fail(
        self,
        execution_id: str,
        *,
        failure_code: str | None = None,
        failure_summary: str | None = None,
        idempotency_key: str | None = None,
    ) -> Execution:
        """Report a failed terminal outcome (future server route)."""
        result = ExecutionResultRequest(
            succeeded=False, failure_code=failure_code, failure_summary=failure_summary
        )
        return self._transition(execution_id, "fail", result.to_payload(), idempotency_key)

    def cancel(
        self,
        execution_id: str,
        *,
        cancellation_reason: str | None = None,
        idempotency_key: str | None = None,
    ) -> Execution:
        """Confirm a cancellation (future server route)."""
        body: dict[str, Any] = {}
        if cancellation_reason is not None:
            body["cancellation_reason"] = cancellation_reason
        return self._transition(execution_id, "cancel", body, idempotency_key)

    def reconcile(  # pylint: disable=too-many-arguments
        self,
        execution_id: str,
        *,
        succeeded: bool,
        result_summary: str | None = None,
        failure_code: str | None = None,
        idempotency_key: str | None = None,
    ) -> Execution:
        """Resolve a TIMED_OUT/UNKNOWN execution (future server route)."""
        result = ExecutionResultRequest(
            succeeded=succeeded, result_summary=result_summary, failure_code=failure_code
        )
        return self._transition(execution_id, "reconcile", result.to_payload(), idempotency_key)

    def confirm_cancelled(
        self,
        execution_id: str,
        *,
        cancellation_reason: str | None = None,
        idempotency_key: str | None = None,
    ) -> Execution:
        """Confirm cancellation of an EXECUTING execution (future server route).

        Distinct from :meth:`cancel` (which requests cancellation of a PENDING/
        AUTHORIZED execution); this reports a confirmed terminal CANCELLED outcome.
        """
        body: dict[str, Any] = {}
        _put(body, "cancellation_reason", cancellation_reason)
        return self._transition(execution_id, "confirm_cancelled", body, idempotency_key)

    def mark_timed_out(self, execution_id: str, *, idempotency_key: str | None = None) -> Execution:
        """Report an EXECUTING execution as TIMED_OUT (future server route)."""
        return self._transition(execution_id, "mark_timed_out", {}, idempotency_key)

    def mark_unknown(self, execution_id: str, *, idempotency_key: str | None = None) -> Execution:
        """Report an EXECUTING execution as UNKNOWN (future server route)."""
        return self._transition(execution_id, "mark_unknown", {}, idempotency_key)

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
        idempotency_key: str | None = None,
    ) -> Execution:
        """Report that an execution has started — composes create→authorize→start.

        Returns the **server-confirmed** EXECUTING execution (state always from the
        server; the SDK never fabricates it). ``external_execution_id`` is merged into
        ``metadata`` under the reserved key (copy-on-merge; a conflicting existing
        value raises before any HTTP). ``approval_id`` is transmitted when supplied and
        left to the future server to enforce for ESCALATE — the SDK never fabricates it.

        **No rollback:** if authorize or start fails after create, the SDK does not
        undo prior steps; any partial progress is server-visible and resolved via the
        canonical execution lifecycle. Pending route — 404 today.
        """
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
        execution = self.start(execution.execution_id)
        return execution

    def report_result(  # pylint: disable=too-many-arguments
        self,
        execution_id: str,
        *,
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
        ``observed_effects``; ``result_metadata`` → ``metadata``. Returned state is
        always the server's. Pending route — 404 today.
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
            execution_id, _RESULT_TRANSITIONS[status], extra, idempotency_key
        )

    def retry(self, execution_id: str, *, idempotency_key: str | None = None) -> Execution:
        """Seed a new Execution from a FAILED/CANCELLED one (future server route)."""
        response = self._transport.request(
            "POST",
            f"/executions/{execution_id}/retry",
            json={},
            idempotency_key=idempotency_key or generate_idempotency_key(),
        )
        return Execution.from_response(response.body, meta=self._meta(response))

    def _transition(
        self,
        execution_id: str,
        transition: str,
        extra: Mapping[str, Any],
        idempotency_key: str | None,
    ) -> Execution:
        payload: dict[str, Any] = {"transition": transition}
        payload.update(extra)
        response = self._transport.request(
            "PATCH",
            f"/executions/{execution_id}",
            json=payload,
            idempotency_key=idempotency_key or generate_idempotency_key(),
        )
        return Execution.from_response(response.body, meta=self._meta(response))
