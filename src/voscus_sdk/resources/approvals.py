"""Approvals resource — client contract complete, **server route pending**.

Every method here targets the *intended* approvals REST endpoint. No such route
exists on today's server, so against a live Voscus these calls return ``404`` and
the SDK raises :class:`~voscus_sdk.exceptions.VoscusNotFoundError`. The request
shapes and response parsing are exercised by mocked-response unit tests, so the
resource is ready the moment the server route lands. See the support matrix in
``src/voscus_sdk/README.md``.
"""

from __future__ import annotations

from typing import Any, Mapping
from urllib.parse import urlencode

from voscus_sdk.identifiers import generate_idempotency_key
from voscus_sdk.models.approvals import Approval
from voscus_sdk.resources.base import Resource

__all__ = ["Approvals"]


class Approvals(Resource):
    """Client for the (future) approvals endpoints.

    Requires a future server route — see module docstring.
    """

    def list(
        self,
        *,
        project_id: str | None = None,
        status: str | None = None,
    ) -> list[Approval]:
        """List approvals — ``GET /approvals`` (requires a future server route).

        Falls back to the client's ``default_project_id`` when ``project_id`` is
        not given.
        """
        params: dict[str, str] = {}
        effective_project = project_id or self._config.default_project_id
        if effective_project is not None:
            params["project_id"] = effective_project
        if status is not None:
            params["status"] = status
        path = "/approvals" + _query(params)
        response = self._transport.request("GET", path)
        meta = self._meta(response)
        body = response.body
        items = body.get("approvals") if isinstance(body, Mapping) else body
        if not isinstance(items, (list, tuple)):
            items = []
        return [Approval.from_response(item, meta=meta) for item in items]

    def get(self, approval_id: str) -> Approval:
        """Fetch one approval — ``GET /approvals/{id}`` (future server route)."""
        response = self._transport.request("GET", f"/approvals/{approval_id}")
        return Approval.from_response(response.body, meta=self._meta(response))

    def approve(  # pylint: disable=too-many-arguments
        self,
        approval_id: str,
        *,
        reviewer: str,
        reason: str | None = None,
        conditions: Mapping[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> Approval:
        """Approve — ``POST /approvals/{id}/approve`` (future server route)."""
        return self._decide(
            approval_id, "approve",
            reviewer=reviewer, reason=reason, conditions=conditions,
            idempotency_key=idempotency_key,
        )

    def reject(
        self,
        approval_id: str,
        *,
        reviewer: str,
        reason: str | None = None,
        idempotency_key: str | None = None,
    ) -> Approval:
        """Reject — ``POST /approvals/{id}/reject`` (future server route)."""
        return self._decide(
            approval_id, "reject",
            reviewer=reviewer, reason=reason, conditions=None,
            idempotency_key=idempotency_key,
        )

    def _decide(  # pylint: disable=too-many-arguments
        self,
        approval_id: str,
        action: str,
        *,
        reviewer: str,
        reason: str | None,
        conditions: Mapping[str, Any] | None,
        idempotency_key: str | None,
    ) -> Approval:
        payload: dict[str, Any] = {"reviewer": reviewer}
        if reason is not None:
            payload["reason"] = reason
        if conditions is not None:
            payload["conditions"] = dict(conditions)
        response = self._transport.request(
            "POST",
            f"/approvals/{approval_id}/{action}",
            json=payload,
            idempotency_key=idempotency_key or generate_idempotency_key(),
        )
        return Approval.from_response(response.body, meta=self._meta(response))


def _query(params: Mapping[str, str]) -> str:
    if not params:
        return ""
    return "?" + urlencode(params)
