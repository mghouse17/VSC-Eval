"""Operation-specific normalized results + status→error mapping (D12, D13, R5).

The gateway returns the **real** status code + GitHub request-id and a per-operation
normalized result derived from the actual response — not the raw body. Each
operation has a typed result so a safe field never silently disappears behind one
generic allowlist. ``raise_for_status`` maps a non-2xx response to a stable typed
error carrying only safe fields (status, GitHub ``message``, request-id, retry-after).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from voscus.github_gateway.client import GitHubApiResponse
from voscus.github_gateway.errors import (
    GitHubApiError,
    GitHubAuthorizationError,
    GitHubConflictError,
    GitHubRateLimitedError,
    GitHubResourceNotFoundError,
    GitHubUpstreamError,
    GitHubValidationError,
)

__all__ = [
    "PullRequestResult",
    "MergeResult",
    "BranchDeletionResult",
    "ContentUpdateResult",
    "WorkflowDispatchResult",
    "ReleaseResult",
    "raise_for_status",
    "normalize_pull_request",
    "normalize_merge",
    "normalize_branch_deletion",
    "normalize_content_update",
    "normalize_workflow_dispatch",
    "normalize_release",
]


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


@dataclass(frozen=True)
class PullRequestResult:
    """Normalized pull-request result (safe fields)."""
    number: int | None
    state: str | None
    draft: bool | None
    html_url: str | None
    head_sha: str | None
    base_ref: str | None
    merged: bool | None

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass(frozen=True)
class MergeResult:
    """Normalized merge result."""
    merged: bool | None
    sha: str | None
    message: str | None

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass(frozen=True)
class BranchDeletionResult:
    """Normalized branch-deletion result."""
    ref: str
    deleted: bool

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass(frozen=True)
class ContentUpdateResult:
    """Normalized content-update result."""
    commit_sha: str | None
    content_sha: str | None
    path: str | None

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass(frozen=True)
class WorkflowDispatchResult:
    """Normalized workflow-dispatch result."""
    dispatched: bool
    status_code: int
    workflow_run_id: int | None
    run_url: str | None

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass(frozen=True)
class ReleaseResult:
    """Normalized release result."""
    id: int | None
    tag_name: str | None
    html_url: str | None
    draft: bool | None
    prerelease: bool | None

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


def normalize_pull_request(response: GitHubApiResponse) -> PullRequestResult:
    data = _as_dict(response.json)
    head = _as_dict(data.get("head"))
    base = _as_dict(data.get("base"))
    return PullRequestResult(
        number=data.get("number"), state=data.get("state"), draft=data.get("draft"),
        html_url=data.get("html_url"), head_sha=head.get("sha"),
        base_ref=base.get("ref"), merged=data.get("merged"),
    )


def normalize_merge(response: GitHubApiResponse) -> MergeResult:
    data = _as_dict(response.json)
    return MergeResult(
        merged=data.get("merged"), sha=data.get("sha"), message=data.get("message")
    )


def normalize_branch_deletion(ref: str, response: GitHubApiResponse) -> BranchDeletionResult:
    return BranchDeletionResult(ref=ref, deleted=response.status_code == 204)


def normalize_content_update(response: GitHubApiResponse) -> ContentUpdateResult:
    data = _as_dict(response.json)
    commit = _as_dict(data.get("commit"))
    content = _as_dict(data.get("content"))
    return ContentUpdateResult(
        commit_sha=commit.get("sha"), content_sha=content.get("sha"),
        path=content.get("path"),
    )


def normalize_workflow_dispatch(response: GitHubApiResponse) -> WorkflowDispatchResult:
    data = _as_dict(response.json)
    run_id = data.get("workflow_run_id")
    return WorkflowDispatchResult(
        dispatched=response.status_code in {200, 204},
        status_code=response.status_code,
        workflow_run_id=(
            run_id if isinstance(run_id, int) and not isinstance(run_id, bool)
            and run_id > 0 else None
        ),
        run_url=data.get("run_url") if isinstance(data.get("run_url"), str) else None,
    )


def normalize_release(response: GitHubApiResponse) -> ReleaseResult:
    data = _as_dict(response.json)
    return ReleaseResult(
        id=data.get("id"), tag_name=data.get("tag_name"), html_url=data.get("html_url"),
        draft=data.get("draft"), prerelease=data.get("prerelease"),
    )


def raise_for_status(response: GitHubApiResponse) -> None:
    """Map a non-2xx GitHub response to a stable typed error (safe fields only)."""
    if response.ok or response.status_code == 204:
        return
    status = response.status_code
    message = _safe_message(response.json)
    kwargs = {
        "status_code": status, "github_message": message,
        "github_request_id": response.request_id,
        "retry_after_seconds": response.retry_after_seconds,
    }
    if status in (401, 403):
        raise GitHubAuthorizationError(**kwargs)
    if status == 404:
        raise GitHubResourceNotFoundError(**kwargs)
    if status == 409:
        raise GitHubConflictError(**kwargs)
    if status == 422:
        raise GitHubValidationError(**kwargs)
    if status == 429:
        raise GitHubRateLimitedError(**kwargs)
    if status >= 500:
        raise GitHubUpstreamError(**kwargs)
    raise GitHubApiError(**kwargs)


def _safe_message(payload: Any) -> str | None:
    data = _as_dict(payload)
    message = data.get("message")
    return message if isinstance(message, str) else None
