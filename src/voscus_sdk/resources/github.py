"""Typed client resource for the governed GitHub mutation boundary."""

from __future__ import annotations

from voscus_sdk.identifiers import generate_idempotency_key
from voscus_sdk.models.github import GitHubGatewayResult, GitHubOperationRequest
from voscus_sdk.resources.base import Resource

__all__ = ["GitHubOperations"]


class GitHubOperations(Resource):
    """Execute only the server's seven typed GitHub operations."""

    def execute(  # pylint: disable=too-many-arguments
        self,
        operation: GitHubOperationRequest,
        *,
        idempotency_key: str | None = None,
        project_id: str | None = None,
        session_id: str | None = None,
        run_id: str | None = None,
    ) -> GitHubGatewayResult:
        """Submit a mutation; retry the same key after an approval is resolved."""
        scope = project_id if project_id is not None else self._config.default_project_id
        payload = operation.to_payload()
        if session_id is not None:
            payload["session_id"] = session_id
        if run_id is not None:
            payload["run_id"] = run_id
        response = self._transport.request(
            "POST", "/github/operations", json=payload,
            idempotency_key=idempotency_key or generate_idempotency_key(),
            project_id=scope,
        )
        return GitHubGatewayResult.from_response(response.body, meta=self._meta(response))
