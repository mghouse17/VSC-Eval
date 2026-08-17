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

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping

from voscus.domain_model.enums import ExecutionStatus

__all__ = [
    "WORKFLOW_CORRELATION_INPUT",
    "WORKFLOW_RUN_NAME_PREFIX",
    "CONTENT_CORRELATION_TRAILER",
    "MAX_COMMIT_MESSAGE_BYTES",
    "CorrelationTrailerError",
    "canonical_commit_message",
    "apply_correlation_trailer",
    "strip_correlation_trailer",
    "is_correlation_token",
    "GitHubOperation",
    "PullRequestChangedFile",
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

# ---------------------------------------------------------------------------
# The content-update correlation trailer
# ---------------------------------------------------------------------------
#
# A content update is only attributable to the operation that caused it if the
# commit itself carries a server-owned, unguessable token minted before dispatch.
# GitHub offers no other carrier that survives a lost response, so the token is
# appended to the commit message as a standard Git trailer.
#
# This is a GOVERNED TRANSFORMATION, not a no-op: the caller's message is
# preserved as an exact prefix, but the message GitHub stores is not byte-for-byte
# what the caller sent. Insertion and verification share the functions below so
# the two can never drift.
#
# Invertibility is the subtle part. "Preserve the caller's message as an exact
# prefix" and "exactly one blank line before the trailer" cannot both hold when
# the caller's message ends in newlines: stripping "\n\n<trailer>" during
# verification could remove bytes that were the caller's, silently invalidating
# the persisted message digest. The message is therefore canonicalized ONCE, up
# front, and that canonical form — never the raw one — is what feeds the
# fingerprints, the persisted digest, the dispatched message, and recovery's
# prefix check.

CONTENT_CORRELATION_TRAILER = "Voscus-Operation-Id"
MAX_COMMIT_MESSAGE_BYTES = 8192

_CORRELATION_TOKEN = re.compile(r"^vc_[0-9a-f]{64}$")
# Matches the reserved key at the start of any line, in any casing, so a caller
# cannot smuggle in a line that would later read as a second trailer.
_RESERVED_TRAILER = re.compile(
    rf"^[ \t]*{re.escape(CONTENT_CORRELATION_TRAILER)}[ \t]*:",
    re.IGNORECASE | re.MULTILINE,
)


class CorrelationTrailerError(ValueError):
    """The commit message or correlation violates the trailer contract."""


def is_correlation_token(value: object) -> bool:
    """A server-minted correlation: ``vc_`` plus exactly 64 lowercase hex."""
    return isinstance(value, str) and _CORRELATION_TOKEN.fullmatch(value) is not None


def _strip_trailing_blank_lines(text: str) -> str:
    """Drop trailing lines whose entire content is whitespace — and nothing else.

    Deliberately not ``rstrip()``. Stripping characters would also eat spaces and
    tabs from the final *nonblank* line, which are part of the caller's message:
    ``"fix"`` and ``"fix "`` would collapse to one identity, so reusing an
    idempotency key across them would replay instead of conflicting, and a
    recovered message digest could not tell them apart. Whole blank lines carry
    no such meaning, so those are removed.

    Shared by canonicalization and by the inverse check, so the two cannot drift.
    """
    lines = text.split("\n")
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines)


def canonical_commit_message(message: object) -> str:
    """The one representation every consumer of the message must use.

    Normalizes line endings and removes trailing whitespace-only lines, so the
    canonical form never ends in a newline and appending the trailer is exactly
    reversible. Every character of the final retained line survives, trailing
    spaces and tabs included. Two callers differing only in line endings share
    one identity, which is the correct reading of their intent; two differing in
    the last line's trailing whitespace do not.
    """
    if not isinstance(message, str):
        raise CorrelationTrailerError("commit message must be a string")
    normalized = _strip_trailing_blank_lines(
        message.replace("\r\n", "\n").replace("\r", "\n")
    )
    if not normalized:
        raise CorrelationTrailerError("commit message is empty")
    if _RESERVED_TRAILER.search(normalized):
        raise CorrelationTrailerError(
            f"commit message must not contain the reserved "
            f"{CONTENT_CORRELATION_TRAILER} trailer"
        )
    return normalized


def apply_correlation_trailer(canonical: str, correlation: str) -> str:
    """Append exactly one canonical trailer as the message's final line."""
    if not is_correlation_token(correlation):
        raise CorrelationTrailerError("server-owned correlation is malformed")
    if _RESERVED_TRAILER.search(canonical):
        raise CorrelationTrailerError("commit message already carries the trailer")
    transformed = f"{canonical}\n\n{CONTENT_CORRELATION_TRAILER}: {correlation}"
    if len(transformed.encode("utf-8")) > MAX_COMMIT_MESSAGE_BYTES:
        raise CorrelationTrailerError("commit message is too long for the trailer")
    return transformed


def strip_correlation_trailer(message: object) -> tuple[str, str] | None:
    """Reverse :func:`apply_correlation_trailer`, or ``None`` if it does not hold.

    Returns ``(canonical_prefix, correlation)``. Deliberately strict: the trailer
    must be the final line, preceded by exactly one blank line, and must be the
    only occurrence — anything else is not a message this gateway produced.

    The prefix must already be canonical. That test is
    :func:`_strip_trailing_blank_lines`, not ``rstrip()``: a canonical message
    may legitimately end in spaces or tabs, and rejecting those here would break
    invertibility for exactly the messages the line-based rule exists to support.
    """
    if not isinstance(message, str):
        return None
    normalized = message.replace("\r\n", "\n").replace("\r", "\n")
    suffix = f"\n\n{CONTENT_CORRELATION_TRAILER}: "
    marker = normalized.rfind(suffix)
    if marker < 0:
        return None
    prefix = normalized[:marker]
    correlation = normalized[marker + len(suffix):]
    if not is_correlation_token(correlation):
        return None
    if len(_RESERVED_TRAILER.findall(normalized)) != 1:
        return None
    if not prefix or prefix != _strip_trailing_blank_lines(prefix):
        return None
    return prefix, correlation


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
class PullRequestChangedFile:
    """Safe typed metadata for one file reported by GitHub's PR-files API."""

    path: str
    status: str
    additions: int
    deletions: int
    changes: int
    previous_path: str | None = None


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
