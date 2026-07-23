"""Executions resource — client contract complete, **server route pending**.

Maps each execution lifecycle operation to its *intended* REST endpoint:

- ``create``   -> ``POST /actions/{action_id}/executions``
- ``get``      -> ``GET  /executions/{execution_id}``
- transitions  -> ``PATCH /executions/{execution_id}`` with a ``transition`` verb
  (``authorize``/``start``/``complete``/``fail``/``cancel``/``reconcile``)
- ``retry``    -> ``POST /executions/{execution_id}/retry``

None of these routes exist on today's server, so live calls return ``404`` and
raise :class:`~voscus_sdk.exceptions.VoscusNotFoundError`. Execution *state* is
never computed locally — the SDK only serializes intent and parses the server's
result. All mutating calls carry an idempotency key (auto-generated when the
caller does not supply one) so they are safely retryable. See the support matrix
in ``src/voscus_sdk/README.md``.
"""

from __future__ import annotations

from typing import Any, Mapping

from voscus_sdk.identifiers import generate_idempotency_key
from voscus_sdk.models.executions import (
    Execution,
    ExecutionCreateRequest,
    ExecutionResultRequest,
)
from voscus_sdk.resources.base import Resource

__all__ = ["Executions"]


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
