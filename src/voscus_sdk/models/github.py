"""Standalone typed requests and responses for governed GitHub operations."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping, Protocol

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.models.common import ResponseMeta, as_mapping

__all__ = [
    "GitHubOperation",
    "GitHubOperationRequest",
    "CreatePullRequest",
    "UpdatePullRequest",
    "MergePullRequest",
    "DeleteBranch",
    "UpdateRepositoryContent",
    "TriggerWorkflow",
    "CreateRelease",
    "GitHubGatewayResult",
]


class GitHubOperation(str, Enum):
    """Operations accepted by the server's closed GitHub mutation surface."""

    CREATE_PULL_REQUEST = "create_pull_request"
    UPDATE_PULL_REQUEST = "update_pull_request"
    MERGE_PULL_REQUEST = "merge_pull_request"
    DELETE_BRANCH = "delete_branch"
    UPDATE_REPOSITORY_CONTENT = "update_repository_content"
    TRIGGER_WORKFLOW = "trigger_workflow"
    CREATE_RELEASE = "create_release"


class GitHubOperationRequest(Protocol):
    """Structural contract implemented by every typed operation request."""

    def to_payload(self) -> dict[str, Any]:
        """Return the strict JSON payload accepted by ``POST /github/operations``."""


def _repository(owner: str, repository: str) -> str:
    if not owner or not repository or "/" in owner or "/" in repository:
        raise VoscusValidationError("owner and repository must be non-empty path segments")
    return f"{owner}/{repository}"


def _put(payload: dict[str, Any], key: str, value: Any) -> None:
    if value is not None:
        payload[key] = value


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class CreatePullRequest:
    """Create a pull request through the governed gateway."""
    owner: str
    repository: str
    title: str
    head: str
    base: str
    expected_head_sha: str | None = None
    body: str | None = None
    draft: bool = False

    def to_payload(self) -> dict[str, Any]:
        payload = {
            "operation": GitHubOperation.CREATE_PULL_REQUEST.value,
            "repository": _repository(self.owner, self.repository),
            "title": self.title, "head": self.head, "base": self.base,
            "draft": self.draft,
        }
        _put(payload, "body", self.body)
        _put(payload, "expected_head_sha", self.expected_head_sha)
        return payload


@dataclass(frozen=True, kw_only=True)
class UpdatePullRequest:
    """Update pull-request metadata or state."""
    owner: str
    repository: str
    pull_number: int
    title: str | None = None
    body: str | None = None
    state: str | None = None
    base: str | None = None

    def to_payload(self) -> dict[str, Any]:
        payload = {
            "operation": GitHubOperation.UPDATE_PULL_REQUEST.value,
            "repository": _repository(self.owner, self.repository),
            "pull_number": self.pull_number,
        }
        for key in ("title", "body", "state", "base"):
            _put(payload, key, getattr(self, key))
        return payload


@dataclass(frozen=True, kw_only=True)
class MergePullRequest:
    """Merge a pull request bound to its expected head commit."""
    owner: str
    repository: str
    pull_number: int
    merge_method: str
    expected_head_sha: str
    commit_title: str | None = None
    commit_message: str | None = None

    def to_payload(self) -> dict[str, Any]:
        payload = {
            "operation": GitHubOperation.MERGE_PULL_REQUEST.value,
            "repository": _repository(self.owner, self.repository),
            "pull_number": self.pull_number,
            "merge_method": self.merge_method,
            "expected_head_sha": self.expected_head_sha,
        }
        _put(payload, "commit_title", self.commit_title)
        _put(payload, "commit_message", self.commit_message)
        return payload


@dataclass(frozen=True, kw_only=True)
class DeleteBranch:
    """Delete a non-protected branch bound to its expected commit."""
    owner: str
    repository: str
    branch: str
    expected_sha: str

    def to_payload(self) -> dict[str, Any]:
        return {
            "operation": GitHubOperation.DELETE_BRANCH.value,
            "repository": _repository(self.owner, self.repository),
            "branch": self.branch, "expected_sha": self.expected_sha,
        }


@dataclass(frozen=True, kw_only=True)
class UpdateRepositoryContent:
    """Create or replace repository content without persisting its raw bytes."""
    owner: str
    repository: str
    path: str
    branch: str
    message: str
    content: bytes
    expected_sha: str | None = None

    def to_payload(self) -> dict[str, Any]:
        payload = {
            "operation": GitHubOperation.UPDATE_REPOSITORY_CONTENT.value,
            "repository": _repository(self.owner, self.repository),
            "path": self.path, "branch": self.branch, "message": self.message,
            "content_base64": base64.b64encode(self.content).decode("ascii"),
        }
        _put(payload, "expected_sha", self.expected_sha)
        return payload


@dataclass(frozen=True, kw_only=True)
class TriggerWorkflow:
    """Dispatch an allowlisted workflow with string inputs."""
    owner: str
    repository: str
    workflow_id: str
    ref: str
    inputs: Mapping[str, str] = field(default_factory=dict)

    def to_payload(self) -> dict[str, Any]:
        return {
            "operation": GitHubOperation.TRIGGER_WORKFLOW.value,
            "repository": _repository(self.owner, self.repository),
            "workflow_id": self.workflow_id, "ref": self.ref,
            "inputs": dict(self.inputs),
        }


@dataclass(frozen=True, kw_only=True)
class CreateRelease:  # pylint: disable=too-many-instance-attributes
    """Create a release at an explicit target commitish."""
    owner: str
    repository: str
    tag_name: str
    target_commitish: str
    name: str | None = None
    body: str | None = None
    draft: bool = False
    prerelease: bool = False

    def to_payload(self) -> dict[str, Any]:
        payload = {
            "operation": GitHubOperation.CREATE_RELEASE.value,
            "repository": _repository(self.owner, self.repository),
            "tag_name": self.tag_name, "target_commitish": self.target_commitish,
            "draft": self.draft, "prerelease": self.prerelease,
        }
        _put(payload, "name", self.name)
        _put(payload, "body", self.body)
        return payload


@dataclass(frozen=True, slots=True)
class GitHubGatewayResult:  # pylint: disable=too-many-instance-attributes
    """Server-confirmed mutation result; the SDK never infers execution state."""

    operation: str
    repository: str
    decision: str
    action_id: str
    decision_id: str
    approval_id: str | None
    forwarded: bool
    not_forwarded_reason: str | None
    execution_id: str | None
    capability_id: str | None
    execution_status: str | None
    github_status_code: int | None
    github_request_id: str | None
    github_result: Any
    warnings: tuple[str, ...]
    meta: ResponseMeta

    @classmethod
    def from_response(cls, body: Any, *, meta: ResponseMeta) -> "GitHubGatewayResult":
        data = as_mapping(body, field="GitHub gateway result")
        required_strings = ("operation", "repository", "decision", "action_id", "decision_id")
        for key in required_strings:
            if not isinstance(data.get(key), str) or not data[key]:
                raise VoscusValidationError(f"{key} must be a non-empty string")
        forwarded = data.get("forwarded")
        if not isinstance(forwarded, bool):
            raise VoscusValidationError("forwarded must be a boolean")
        raw_warnings = data.get("warnings", [])
        if not isinstance(raw_warnings, list) or not all(
            isinstance(item, str) for item in raw_warnings
        ):
            raise VoscusValidationError("warnings must be a list of strings")
        return cls(
            operation=data["operation"], repository=data["repository"],
            decision=data["decision"], action_id=data["action_id"],
            decision_id=data["decision_id"], approval_id=data.get("approval_id"),
            forwarded=forwarded, not_forwarded_reason=data.get("not_forwarded_reason"),
            execution_id=data.get("execution_id"), capability_id=data.get("capability_id"),
            execution_status=data.get("execution_status"),
            github_status_code=data.get("github_status_code"),
            github_request_id=data.get("github_request_id"),
            github_result=data.get("github_result"), warnings=tuple(raw_warnings), meta=meta,
        )
