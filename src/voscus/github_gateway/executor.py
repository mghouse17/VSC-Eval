"""Gateway executor — revalidate → forward → normalize (D7, D10, R5).

Claims the single-use capability, **re-observes** the security-critical GitHub state
and re-checks both fingerprints + the caller lease (stale ⇒ reject before any
mutation), forwards exactly one fixed GitHub mutation via the client, maps a non-2xx
response to a typed error, and returns the operation-specific normalized result. The
capability is **consumed on every path after claim** (R3) — a stale revalidation, a
GitHub/transport error, or success — so a partial/uncertain call can never replay.
Raw content and workflow input values are used only here (ephemeral) and never
persisted.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from voscus.github_gateway import preflight, responses
from voscus.github_gateway.authorization import CapabilityRegistry, GitHubExecutionCapability
from voscus.github_gateway.client import GitHubApiResponse, GitHubClient
from voscus.github_gateway.config import GitHubGatewayConfig
from voscus.github_gateway.errors import (
    AuthorizationMismatchError,
    GitHubUpstreamError,
    PreflightStaleError,
)
from voscus.github_gateway.models import (
    CreatePullRequest,
    CreateRelease,
    DeleteBranch,
    GitHubOperation,
    GitHubRequest,
    MergePullRequest,
    TriggerWorkflow,
    UpdatePullRequest,
    UpdateRepositoryContent,
    WORKFLOW_CORRELATION_INPUT,
    apply_correlation_trailer,
    canonical_commit_message,
    is_correlation_token,
)
from voscus.github_gateway.observations import stale_reason
from voscus.github_gateway.preflight import GitHubAssessment

__all__ = ["GitHubExecutor", "ForwardResult"]


@dataclass(frozen=True)
class ForwardResult:
    """The upstream response + the operation-specific normalized result."""

    response: GitHubApiResponse
    normalized: Any


class GitHubExecutor:
    """Revalidates + forwards one gateway mutation with a single-use capability."""

    def __init__(
        self, config: GitHubGatewayConfig, registry: CapabilityRegistry, *,
        active_policy_digest: Callable[[], str],
    ) -> None:
        self._config = config
        self._registry = registry
        self._active_policy_digest = active_policy_digest

    def execute(  # pylint: disable=too-many-arguments
        self,
        request: GitHubRequest,
        capability: GitHubExecutionCapability,
        *,
        actor_id: str,
        client: GitHubClient,
        correlation_id: str | None = None,
    ) -> ForwardResult:
        """Claim, revalidate, forward, normalize — consuming the capability always."""
        self._registry.claim(capability)
        try:
            if self._active_policy_digest() != capability.policy_digest:
                raise AuthorizationMismatchError(detail="active policy digest changed")
            self._revalidate(request, actor_id, capability, client)
        except Exception:
            self._registry.consume(capability)  # invalidated (R3)
            raise
        try:
            response = _forward(request, client, correlation_id=correlation_id)
            responses.raise_for_status(response)
        except Exception:
            self._registry.consume(capability)  # failed (R3)
            raise
        normalized = _normalize(request, response)
        if (
            isinstance(request, CreatePullRequest)
            and request.expected_head_sha is not None
            and normalized.head_sha != request.expected_head_sha
        ):
            self._registry.consume(capability)
            raise GitHubUpstreamError(
                detail="created pull request did not bind the expected head",
                github_request_id=response.request_id,
            )
        if (
            isinstance(request, TriggerWorkflow)
            and normalized.workflow_run_id is None
        ):
            self._registry.consume(capability)
            raise GitHubUpstreamError(
                detail="workflow dispatch response omitted its run identity",
                github_request_id=response.request_id,
            )
        self._registry.consume(capability)       # consumed on success (R3)
        return ForwardResult(response=response, normalized=normalized)

    def _revalidate(
        self, request: GitHubRequest, actor_id: str,
        capability: GitHubExecutionCapability, client: GitHubClient,
    ) -> GitHubAssessment:
        try:
            fresh = preflight.assess(request, actor_id, self._config, client)
        except Exception as exc:  # a structural condition changed since assessment
            raise PreflightStaleError(detail=type(exc).__name__) from exc
        if fresh.request_fingerprint != capability.request_fingerprint:
            raise AuthorizationMismatchError(detail="request fingerprint mismatch")
        if fresh.assessment_fingerprint != capability.assessment_fingerprint:
            raise PreflightStaleError(detail="remote state changed since assessment")
        reason = stale_reason(fresh.observation)
        if reason is not None:
            raise PreflightStaleError(detail=reason)
        return fresh


def _require_correlation(correlation_id: object) -> str:
    """A dispatch that cannot carry its server-owned token must not happen.

    Refusing here rather than proceeding without the token is what keeps the
    correlated operations correlated: a mutation dispatched without one would
    be indistinguishable from anyone else's afterwards.
    """
    if not is_correlation_token(correlation_id):
        raise AuthorizationMismatchError(
            detail="server-owned operation correlation is missing"
        )
    return str(correlation_id)


def _forward(  # pylint: disable=too-many-branches,too-many-return-statements
    request: GitHubRequest, client: GitHubClient, *,
    correlation_id: str | None = None,
) -> GitHubApiResponse:
    if isinstance(request, CreatePullRequest):
        body = {"title": request.title, "head": request.head, "base": request.base,
                "draft": request.draft}
        if request.body is not None:
            body["body"] = request.body
        return client.create_pull_request(request.owner, request.repository, body)
    if isinstance(request, UpdatePullRequest):
        body = {k: v for k, v in (("title", request.title), ("body", request.body),
                                  ("state", request.state), ("base", request.base))
                if v is not None}
        return client.update_pull_request(request.owner, request.repository,
                                          request.pull_number, body)
    if isinstance(request, MergePullRequest):
        body = {"merge_method": request.merge_method, "sha": request.expected_head_sha}
        if request.commit_title is not None:
            body["commit_title"] = request.commit_title
        if request.commit_message is not None:
            body["commit_message"] = request.commit_message
        return client.merge_pull_request(request.owner, request.repository,
                                         request.pull_number, body)
    if isinstance(request, DeleteBranch):
        return client.delete_ref(request.owner, request.repository, f"heads/{request.branch}")
    if isinstance(request, UpdateRepositoryContent):
        # The governed transformation: the caller's canonical message is kept
        # as an exact prefix and the server-owned correlation is appended as a
        # trailer, so a commit produced here can be recognised later from a
        # read alone.
        message = apply_correlation_trailer(
            canonical_commit_message(request.message),
            _require_correlation(correlation_id),
        )
        body = {"message": message, "branch": request.branch,
                "content": GitHubClient.encode_content(request.content)}
        if request.expected_sha is not None:
            body["sha"] = request.expected_sha
        return client.put_content(request.owner, request.repository, request.path, body)
    if isinstance(request, TriggerWorkflow):
        inputs = {
            **dict(request.inputs),
            WORKFLOW_CORRELATION_INPUT: _require_correlation(correlation_id),
        }
        body = {"ref": request.ref, "inputs": inputs}
        return client.dispatch_workflow(request.owner, request.repository,
                                        request.workflow_id, body)
    if isinstance(request, CreateRelease):
        body: dict[str, Any] = {"tag_name": request.tag_name,
                                "target_commitish": request.target_commitish,
                                "draft": request.draft, "prerelease": request.prerelease}
        if request.name is not None:
            body["name"] = request.name
        if request.body is not None:
            body["body"] = request.body
        return client.create_release(request.owner, request.repository, body)
    raise AssertionError("unreachable request type")


def _normalize(request: GitHubRequest, response: GitHubApiResponse) -> Any:
    operation = request.operation
    if operation in (GitHubOperation.CREATE_PULL_REQUEST, GitHubOperation.UPDATE_PULL_REQUEST):
        return responses.normalize_pull_request(response)
    if operation is GitHubOperation.MERGE_PULL_REQUEST:
        return responses.normalize_merge(response)
    if operation is GitHubOperation.DELETE_BRANCH:
        assert isinstance(request, DeleteBranch)
        return responses.normalize_branch_deletion(request.branch, response)
    if operation is GitHubOperation.UPDATE_REPOSITORY_CONTENT:
        return responses.normalize_content_update(response)
    if operation is GitHubOperation.TRIGGER_WORKFLOW:
        return responses.normalize_workflow_dispatch(response)
    return responses.normalize_release(response)
