"""Structural preflight + trusted observation → GitHubAssessment (D4, D6, D11).

Runs the fail-closed structural gates that never reach policy (repository allowlist,
ref/path/workflow validation, merge-method/content-size limits, expected-SHA-for-
overwrite, duplicate release), performs the trusted GitHub observation, builds the
canonical Action, and computes the request/assessment fingerprints. Raises
``GitHubGatewayError`` subclasses; the coordinator audits these as
``github_gateway_preflight_rejected``.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

from voscus.engine.action_schema import Action
from voscus.engine.connector_observation import ConnectorObservation
from voscus.github_gateway import normalizer, repository
from voscus.github_gateway.client import GitHubClient
from voscus.github_gateway.config import GitHubGatewayConfig
from voscus.github_gateway.errors import (
    ContentTooLargeError,
    ExpectedShaRequiredError,
    InvalidRequestError,
    ObservationUnavailableError,
    UnsupportedOperationError,
)
from voscus.github_gateway.fingerprint import assessment_fingerprint, request_fingerprint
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
    CorrelationTrailerError,
    apply_correlation_trailer,
    canonical_commit_message,
)
from voscus.github_gateway.observations import GitHubObservation, observe

__all__ = ["GitHubAssessment", "assess"]

_MERGE_METHODS = {"merge", "squash", "rebase"}
_PR_STATES = {"open", "closed"}
_OBJECT_ID = re.compile(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}")
# A well-formed stand-in used only to prove, before dispatch, that the real
# correlation will fit and that the caller left room for it.
_SPECIMEN_CORRELATION = "vc_" + "0" * 64


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class GitHubAssessment:
    """Consolidated preflight + observation result for one gateway request."""

    request: GitHubRequest
    repository: str
    operation: GitHubOperation
    observation: GitHubObservation
    action: Action
    connector_observation: ConnectorObservation
    request_fingerprint: str
    assessment_fingerprint: str
    warnings: tuple[str, ...] = ()


def assess(
    request: GitHubRequest, actor_id: str,
    config: GitHubGatewayConfig, client: GitHubClient,
) -> GitHubAssessment:
    """Structural validation → trusted observation → Action + fingerprints."""
    repository.require_allowed_repository(config, request.owner, request.repository)
    _validate_structural(request, config)

    observation = observe(request, config, client)
    _validate_post_observation(request, observation)

    action, connector_observation = normalizer.build_action_and_observation(observation, actor_id)
    return GitHubAssessment(
        request=request, repository=observation.repository, operation=request.operation,
        observation=observation, action=action, connector_observation=connector_observation,
        request_fingerprint=request_fingerprint(observation),
        assessment_fingerprint=assessment_fingerprint(observation),
        warnings=_warnings(observation),
    )


def _validate_structural(  # pylint: disable=too-many-branches
    request: GitHubRequest, config: GitHubGatewayConfig
) -> None:
    if isinstance(request, CreatePullRequest):
        _require(request.title, "title")
        _validate_head(request.head)
        repository.validate_branch(request.base)
        if request.expected_head_sha is not None and not re.fullmatch(
            r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", request.expected_head_sha
        ):
            raise InvalidRequestError(detail="expected_head_sha must be a Git object id")
    elif isinstance(request, UpdatePullRequest):
        _require_positive(request.pull_number, "pull_number")
        if request.base is not None:
            repository.validate_branch(request.base)
        if request.state is not None and request.state not in _PR_STATES:
            raise InvalidRequestError(detail="state must be 'open' or 'closed'")
    elif isinstance(request, MergePullRequest):
        _require_positive(request.pull_number, "pull_number")
        if request.merge_method not in _MERGE_METHODS:
            raise UnsupportedOperationError(detail="merge_method must be merge/squash/rebase")
        _require(request.expected_head_sha, "expected_head_sha")
    elif isinstance(request, DeleteBranch):
        repository.validate_branch(request.branch)
        _require(request.expected_sha, "expected_sha")
    elif isinstance(request, UpdateRepositoryContent):
        repository.validate_content_path(request.path)
        repository.validate_branch(request.branch)
        _require(request.message, "message")
        # The commit message must survive the governed trailer transformation:
        # canonicalizable, non-empty, free of the reserved trailer, and short
        # enough that appending the correlation still fits.
        try:
            apply_correlation_trailer(
                canonical_commit_message(request.message), _SPECIMEN_CORRELATION,
            )
        except CorrelationTrailerError as exc:
            raise InvalidRequestError(detail=str(exc)) from exc
        if request.expected_sha is not None and not _OBJECT_ID.fullmatch(
            request.expected_sha
        ):
            raise InvalidRequestError(detail="expected_sha must be a Git object id")
        if len(request.content) > config.max_content_bytes:
            raise ContentTooLargeError()
    elif isinstance(request, TriggerWorkflow):
        repository.validate_workflow_id(request.workflow_id)
        if not config.is_workflow_allowed(request.workflow_id):
            raise UnsupportedOperationError(detail="workflow is not on the dispatch allowlist")
        repository.validate_ref_name(request.ref)
        _validate_inputs(request.inputs)
        if WORKFLOW_CORRELATION_INPUT in request.inputs:
            raise InvalidRequestError(
                detail="the workflow correlation input is server-owned"
            )
    elif isinstance(request, CreateRelease):
        repository.validate_tag(request.tag_name)
        _require(request.target_commitish, "target_commitish")
    else:
        raise UnsupportedOperationError(detail="unknown request type")


def _validate_post_observation(request: GitHubRequest, observation: GitHubObservation) -> None:
    signals = observation.signals
    if isinstance(request, CreatePullRequest) and (
        signals.get("status_unknown") or signals.get("head_status_unknown")
    ):
        raise ObservationUnavailableError(
            detail="the pull-request or head state could not be verified"
        )
    if isinstance(request, CreatePullRequest) and signals.get("duplicate_pull"):
        raise UnsupportedOperationError(
            detail="an open pull request already exists for this head and base"
        )
    if isinstance(request, CreatePullRequest) and signals.get("head_sha_stale"):
        raise InvalidRequestError(detail="the pull-request head does not match expected_head_sha")
    if isinstance(request, UpdatePullRequest):
        # Fail closed rather than degrading to field-only matching. Without a
        # well-formed observed head there is nothing to bind the capability to
        # and nothing for recovery to require, so the operation must not run.
        if signals.get("status_unknown"):
            raise ObservationUnavailableError(
                detail="the pull-request state could not be verified"
            )
        if not _OBJECT_ID.fullmatch(
            str(observation.expected_remote.get("observed_head_sha") or "")
        ):
            raise ObservationUnavailableError(
                detail="the pull request reported no usable head commit"
            )
    if isinstance(request, UpdateRepositoryContent):
        if signals.get("overwrite") and request.expected_sha is None:
            raise ExpectedShaRequiredError()
    if isinstance(request, TriggerWorkflow):
        if signals.get("status_unknown"):
            raise ObservationUnavailableError(
                detail="the workflow correlation contract could not be verified"
            )
        if signals.get("correlation_contract") is not True:
            raise UnsupportedOperationError(
                detail="workflow must implement the Voscus correlation contract"
            )
    if isinstance(request, CreateRelease) and signals.get("duplicate_release"):
        raise UnsupportedOperationError(detail="a release already exists for this tag")


def _validate_head(head: str) -> None:
    if ":" in head:
        owner, _, branch = head.partition(":")
        if not owner:
            raise InvalidRequestError(detail="head owner is empty")
        repository.validate_branch(branch)
    else:
        repository.validate_branch(head)


def _validate_inputs(inputs) -> None:
    for name in inputs:
        if not name or not isinstance(name, str) or any(c.isspace() for c in name):
            raise InvalidRequestError(detail="workflow input names must be non-empty tokens")


def _require(value, field: str) -> None:
    if value is None or (isinstance(value, str) and not value.strip()):
        raise InvalidRequestError(detail=f"{field} is required")


def _require_positive(value: int, field: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise InvalidRequestError(detail=f"{field} must be a positive integer")


def _warnings(observation: GitHubObservation) -> tuple[str, ...]:
    warnings: list[str] = []
    signals = observation.signals
    if signals.get("status_unknown"):
        warnings.append("Some GitHub state could not be verified.")
    for key, message in (
        ("protected_base", "The pull request targets a protected base branch."),
        ("protected_branch", "The operation targets a protected branch."),
        ("deployment_workflow", "The workflow looks like a deployment/production workflow."),
        ("public_release", "The release is public."),
        ("sensitive_path", "The content path is sensitive."),
    ):
        if signals.get(key):
            warnings.append(message)
    return tuple(warnings)
