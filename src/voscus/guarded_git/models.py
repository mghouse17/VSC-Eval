"""Typed request / observation / assessment / result models for guarded git.

Requests are **structured** (never raw argv): a commit carries its message + amend
flag; a push carries a remote NAME + one structured refspec update. Observations
are the connector's independently derived facts. Secret material never enters these
models (git handles no secrets); commit messages are bound by digest.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from voscus.observers.models import TrustedObserverFindings

__all__ = [
    "GitOperation",
    "GitStageRequest",
    "GitCommitRequest",
    "GitPushUpdate",
    "GitPushRequest",
    "GitActionRequest",
    "CommitObservation",
    "StageObservation",
    "PushUpdateObservation",
    "PushObservation",
    "GitPreflightAssessment",
    "GitPublicOutcome",
    "GitExecutionResult",
    "message_digest",
]


def message_digest(message: str) -> str:
    """Stable SHA-256 digest of a commit message (bound, never echoed raw)."""
    return hashlib.sha256(message.encode("utf-8")).hexdigest()


class GitOperation(str, Enum):
    """The supported guarded git operations (Phase 3)."""

    STAGE = "stage"
    COMMIT = "commit"
    PUSH = "push"


# --- requests ---------------------------------------------------------------

@dataclass(frozen=True, kw_only=True)
class GitStageRequest:
    """Stage exact current bytes for a bounded set of repository-relative files."""

    paths: tuple[str, ...]

    @property
    def operation(self) -> GitOperation:
        return GitOperation.STAGE


@dataclass(frozen=True, kw_only=True)
class GitCommitRequest:
    """A structured ``git commit`` request."""

    message: str
    amend: bool = False
    allow_empty: bool = False  # unsupported in Phase 3 (structurally rejected)

    @property
    def operation(self) -> GitOperation:
        return GitOperation.COMMIT


@dataclass(frozen=True, kw_only=True)
class GitPushUpdate:
    """A single structured push refspec update (``<src>:<dst>``)."""

    source_ref: str | None          # None only for a delete (rejected in Phase 3)
    destination_ref: str            # canonicalized to refs/heads/<name>
    caller_expected_remote_oid: str | None = None  # force-with-lease expectation ONLY


@dataclass(frozen=True, kw_only=True)
class GitPushRequest:
    """A structured ``git push`` request (one branch update in Phase 3)."""

    remote: str                     # a CONFIGURED remote NAME, never a raw URL
    updates: tuple[GitPushUpdate, ...]
    force: bool = False
    force_with_lease: bool = False
    set_upstream: bool = False

    @property
    def operation(self) -> GitOperation:
        return GitOperation.PUSH


GitActionRequest = GitStageRequest | GitCommitRequest | GitPushRequest


# --- observations -----------------------------------------------------------

@dataclass(frozen=True, kw_only=True)
class StageObservation:
    """Exact file and index state authorized for one staging mutation."""

    branch: str
    index_sha256: str
    files: tuple[tuple[str, str, str], ...]  # path, content sha256, git mode
    sensitive_files: tuple[str, ...]

    def to_metadata(self) -> dict[str, Any]:
        return {
            "branch": self.branch,
            "index_sha256": self.index_sha256,
            "paths": [path for path, _digest, _mode in self.files],
            "content_sha256": {path: digest for path, digest, _mode in self.files},
            "sensitive_file_count": len(self.sensitive_files),
        }


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class CommitObservation:
    """Independently observed facts about a pending commit."""

    branch: str
    head_before: str | None          # None on an unborn branch (first commit)
    staged_tree_oid: str
    head_tree_oid: str | None
    message_digest: str
    amend: bool
    files_changed: int
    added: int
    deleted: int
    renamed: int
    binary_files: int
    sensitive_files: tuple[str, ...]
    large_commit: bool
    history_rewrite: bool            # amend
    unborn: bool
    parent_oids: tuple[str, ...] = () # immutable parents of approved HEAD
    observer: TrustedObserverFindings | None = None  # trusted staged-diff findings

    def to_metadata(self) -> dict[str, Any]:
        metadata = {
            "branch": self.branch,
            "head_before": self.head_before,
            "staged_tree_oid": self.staged_tree_oid,
            "amend": self.amend,
            "files_changed": self.files_changed,
            "added": self.added, "deleted": self.deleted, "renamed": self.renamed,
            "binary_files": self.binary_files,
            "sensitive_file_count": len(self.sensitive_files),
            "large_commit": self.large_commit,
            "history_rewrite": self.history_rewrite,
            "parent_oids": list(self.parent_oids),
        }
        if self.observer is not None:
            metadata["observer"] = self.observer.to_audit_metadata()
        return metadata


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class PushUpdateObservation:
    """Independently observed facts about one push refspec update."""

    source_ref: str
    destination_ref: str             # canonical
    source_oid: str
    observed_remote_oid: str | None  # trusted ls-remote read at assessment
    approved_remote_oid: str | None  # the OID the capability binds to (== observed)
    caller_expected_remote_oid: str | None
    new_branch: bool
    non_fast_forward: bool
    protected_branch: bool
    force_intent: bool
    lease_matches: bool | None       # None when no lease supplied
    lease_unknown: bool
    remote_unverified: bool
    ahead_commits: int

    def to_metadata(self) -> dict[str, Any]:
        return {
            "source_ref": self.source_ref,
            "destination_ref": self.destination_ref,
            "source_oid": self.source_oid,
            "observed_remote_oid": self.observed_remote_oid,
            "approved_remote_oid": self.approved_remote_oid,
            "new_branch": self.new_branch,
            "non_fast_forward": self.non_fast_forward,
            "protected_branch": self.protected_branch,
            "force_intent": self.force_intent,
            "lease_matches": self.lease_matches,
            "lease_unknown": self.lease_unknown,
            "remote_unverified": self.remote_unverified,
            "ahead_commits": self.ahead_commits,
        }


@dataclass(frozen=True, kw_only=True)
class PushObservation:
    """Independently observed facts about a push (aggregated over its updates)."""

    remote: str
    remote_url: str | None
    update: PushUpdateObservation    # exactly one in Phase 3
    force: bool
    force_with_lease: bool
    large_push: bool

    def to_metadata(self) -> dict[str, Any]:
        return {
            "remote": self.remote,
            "remote_url": self.remote_url,
            "force": self.force,
            "force_with_lease": self.force_with_lease,
            "large_push": self.large_push,
            "update": self.update.to_metadata(),
        }


# --- assessment -------------------------------------------------------------

@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class GitPreflightAssessment:
    """Consolidated, side-effect-free preflight result for one git operation."""

    operation: GitOperation
    actor_id: str
    action_type: str
    execution_scope: str
    repository_root: str
    request: GitActionRequest
    request_fingerprint: str
    assessment_fingerprint: str
    warnings: tuple[str, ...] = ()
    stage: StageObservation | None = None
    commit: CommitObservation | None = None
    push: PushObservation | None = None

    def to_audit_metadata(self) -> dict[str, Any]:
        base: dict[str, Any] = {
            "operation": self.operation.value,
            "action_type": self.action_type,
            "execution_scope": self.execution_scope,
            "request_fingerprint": self.request_fingerprint,
            "assessment_fingerprint": self.assessment_fingerprint,
            "warnings": list(self.warnings),
        }
        if self.stage is not None:
            base["stage"] = self.stage.to_metadata()
        if self.commit is not None:
            base["commit"] = self.commit.to_metadata()
        if self.push is not None:
            base["push"] = self.push.to_metadata()
        return base


# --- result -----------------------------------------------------------------

class GitPublicOutcome(str, Enum):
    """Terminal outcome of a guarded git execution."""

    SUCCEEDED = "succeeded"
    FAILED = "failed"
    NOT_EXECUTED = "not_executed"


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class GitExecutionResult:
    """Typed public result of a guarded git execution (never raw output/secrets)."""

    operation: GitOperation
    decision: str
    warnings: tuple[str, ...]
    public_outcome: GitPublicOutcome
    head_before: str | None
    head_after: str | None
    branch: str | None
    remote: str | None
    destination_ref: str | None
    exit_code: int | None
    summary: str
    capability_id: str = field(default="")
    operation_id: str = field(default="")

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation": self.operation.value,
            "decision": self.decision,
            "warnings": list(self.warnings),
            "public_outcome": self.public_outcome.value,
            "head_before": self.head_before,
            "head_after": self.head_after,
            "branch": self.branch,
            "remote": self.remote,
            "destination_ref": self.destination_ref,
            "exit_code": self.exit_code,
            "summary": self.summary,
            "capability_id": self.capability_id,
            "operation_id": self.operation_id,
        }
