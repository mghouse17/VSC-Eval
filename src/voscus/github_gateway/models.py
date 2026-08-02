"""Typed, immutable request models + the gateway result (D3, D12, R2, R3).

Requests are structured (never method/url/headers/body). Raw repository content and
workflow input **values** live only on the in-memory request handed to the executor
— they are never copied into the persisted Action, decision, audit, capability, or
result (R2). The result carries the real upstream status/request-id + an
operation-specific normalized result, with nullable execution/capability fields for
non-forwarded (BLOCK) outcomes (R3).
"""

# pylint: disable=mixed-line-endings

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping

from voscus.domain_model.enums import ExecutionStatus

__all__ = [
    "WORKFLOW_CORRELATION_INPUT",
    "WORKFLOW_RUN_NAME_PREFIX",
    "GitHubOperation",
    "CreatePullRequest",
    "UpdatePullRequest",
    "MergePullRequest",
    "DeleteBranch",
    "UpdateRepositoryContent",
    "TriggerWorkflow",
    "CreateRelease",
    "GitHubRequest",
    "GitHubGatewayResult",
]

WORKFLOW_CORRELATION_INPUT = "voscus_correlation_id"
WORKFLOW_RUN_NAME_PREFIX = "voscus:"


class GitHubOperation(str, Enum):
    """The supported typed gateway operations."""

    CREATE_PULL_REQUEST = "create_pull_request"
    UPDATE_PULL_REQUEST = "update_pull_request"
    MERGE_PULL_REQUEST = "merge_pull_request"
    DELETE_BRANCH = "delete_branch"
    UPDATE_REPOSITORY_CONTENT = "update_repository_content"
    TRIGGER_WORKFLOW = "trigger_workflow"
    CREATE_RELEASE = "create_release"


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class CreatePullRequest:
    """Create a pull request."""
    owner: str
    repository: str
    title: str
    head: str
    base: str
    expected_head_sha: str | None = None
    body: str | None = None
    draft: bool = False
    operation = GitHubOperation.CREATE_PULL_REQUEST


@dataclass(frozen=True, kw_only=True)
class UpdatePullRequest:
    """Update a pull request's metadata/state/base."""
    owner: str
    repository: str
    pull_number: int
    title: str | None = None
    body: str | None = None
    state: str | None = None
    base: str | None = None
    operation = GitHubOperation.UPDATE_PULL_REQUEST


@dataclass(frozen=True, kw_only=True)
class MergePullRequest:
    """Merge a pull request (bound to an expected head SHA)."""
    owner: str
    repository: str
    pull_number: int
    merge_method: str
    expected_head_sha: str
    commit_title: str | None = None
    commit_message: str | None = None
    operation = GitHubOperation.MERGE_PULL_REQUEST


@dataclass(frozen=True, kw_only=True)
class DeleteBranch:
    """Delete a branch (bound to an expected SHA)."""
    owner: str
    repository: str
    branch: str
    expected_sha: str
    operation = GitHubOperation.DELETE_BRANCH


@dataclass(frozen=True, kw_only=True)
class UpdateRepositoryContent:
    """Create or update a file's content on a branch."""
    owner: str
    repository: str
    path: str
    branch: str
    message: str
    content: bytes                 # EPHEMERAL — never persisted (R2)
    expected_sha: str | None = None
    operation = GitHubOperation.UPDATE_REPOSITORY_CONTENT


@dataclass(frozen=True, kw_only=True)
class TriggerWorkflow:
    """Dispatch a workflow on a ref with typed inputs."""
    owner: str
    repository: str
    workflow_id: str
    ref: str
    inputs: Mapping[str, str] = field(default_factory=dict)  # values EPHEMERAL (R2)
    operation = GitHubOperation.TRIGGER_WORKFLOW


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class CreateRelease:
    """Create a release for a tag."""
    owner: str
    repository: str
    tag_name: str
    target_commitish: str
    name: str | None = None
    body: str | None = None
    draft: bool = False
    prerelease: bool = False
    operation = GitHubOperation.CREATE_RELEASE


GitHubRequest = (
    CreatePullRequest | UpdatePullRequest | MergePullRequest | DeleteBranch
    | UpdateRepositoryContent | TriggerWorkflow | CreateRelease
)


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class GitHubGatewayResult:
    """Outcome of a gateway request: real upstream status + normalized result (R3, R5)."""

    request_id: str
    operation: str
    repository: str
    decision: str
    action_id: str
    decision_id: str
    approval_id: str | None
    forwarded: bool
    not_forwarded_reason: str | None = None
    execution_id: str | None = None
    capability_id: str | None = None
    execution_status: ExecutionStatus | None = None
    github_status_code: int | None = None
    github_request_id: str | None = None
    github_result: Any = None            # an operation-specific typed result, or None
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        result = self.github_result
        return {
            "request_id": self.request_id,
            "operation": self.operation,
            "repository": self.repository,
            "decision": self.decision,
            "action_id": self.action_id,
            "decision_id": self.decision_id,
            "approval_id": self.approval_id,
            "forwarded": self.forwarded,
            "not_forwarded_reason": self.not_forwarded_reason,
            "execution_id": self.execution_id,
            "capability_id": self.capability_id,
            "execution_status": (
                self.execution_status.value if self.execution_status is not None else None
            ),
            "github_status_code": self.github_status_code,
            "github_request_id": self.github_request_id,
            "github_result": result.to_dict() if hasattr(result, "to_dict") else result,
            "warnings": list(self.warnings),
        }
