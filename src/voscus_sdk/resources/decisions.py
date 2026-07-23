"""Decisions resource — the one end-to-end functional resource in v0.1.

- :meth:`Decisions.create` -> ``POST /decisions`` (authenticated, **persists** an
  audited decision record).
- :meth:`Decisions.evaluate` -> ``POST /evaluate`` (authenticated, **no**
  persistence — preview only).

Both endpoints accept exactly ``{"action": <mapping>}`` at the top level and
return the identical evaluation envelope, parsed into an
:class:`~voscus_sdk.models.decisions.EvaluationResponse`. The SDK never computes
a decision locally; the server owns policy, risk, and blast-radius evaluation.

Note on ``project_id``: the HTTP evaluation endpoints validate the Phase-0 engine
Action, whose field set does not include ``project_id`` (an unknown action field
is rejected as ``invalid_action``). ``default_project_id`` is therefore *not*
attached to decision payloads — it is reserved for the future canonical
approvals/executions routes. Passing a ``project_id`` inside ``action`` would be
rejected by the server, by design.
"""

from __future__ import annotations

from typing import Any, Mapping

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.models.decisions import EvaluationResponse
from voscus_sdk.resources.base import Resource

__all__ = ["Decisions"]


class Decisions(Resource):
    """Client for the live ``/decisions`` and ``/evaluate`` endpoints."""

    def create(
        self,
        action: Mapping[str, Any],
        *,
        idempotency_key: str | None = None,
    ) -> EvaluationResponse:
        """Evaluate and **persist** an audited decision via ``POST /decisions``.

        ``action`` is a canonical engine Action mapping; the server validates it
        and assigns its id. Pass an ``idempotency_key`` to make the (mutating)
        call safely retryable — without one, the call is not retried on transient
        failures. Use :func:`~voscus_sdk.identifiers.generate_idempotency_key`.
        """
        payload = {"action": _require_action(action)}
        response = self._transport.request(
            "POST", "/decisions", json=payload, idempotency_key=idempotency_key
        )
        return EvaluationResponse.from_response(response.body, meta=self._meta(response))

    def evaluate(self, action: Mapping[str, Any]) -> EvaluationResponse:
        """Preview-evaluate an action via ``POST /evaluate`` (nothing persisted).

        This is a non-mutating preview: no idempotency key is used and it is
        eligible for automatic retry on transient failures.
        """
        payload = {"action": _require_action(action)}
        response = self._transport.request("POST", "/evaluate", json=payload)
        return EvaluationResponse.from_response(response.body, meta=self._meta(response))


def _require_action(action: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(action, Mapping):
        raise VoscusValidationError("action must be a mapping")
    return dict(action)
