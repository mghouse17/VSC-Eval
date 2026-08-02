"""Structural, side-effect-free preflight for guarded git (D3, D4, D11, D12).

Enforces the fail-closed structural gates that never reach policy evaluation
(repository detection, workspace containment, supported-operation, argument
validation, empty-commit rejection, one-branch-update push, allowlisted remote,
force-with-lease mismatch) and assembles the consolidated ``GitPreflightAssessment``
with its request/assessment fingerprints. Raises ``GuardedGitError`` subclasses;
the facade/runtime audit these as ``guarded_git_preflight_rejected``.
"""

from __future__ import annotations

import os
import hashlib
from pathlib import Path

from voscus.capabilities import ActorIdentity
from voscus.guarded_files.sensitivity import classify
from voscus.guarded_git.config import GuardedGitConfig, canonicalize_ref
from voscus.guarded_git.errors import (
    CorruptRepositoryError,
    DetachedHeadError,
    InvalidGitArgumentError,
    NoStagedChangesError,
    NotARepositoryError,
    PreflightStaleError,
    RemoteNotConfiguredError,
    RepositoryEscapeError,
    UnsafeGitConfigurationError,
    UnsupportedGitOperationError,
)
from voscus.guarded_git.fingerprint import (
    commit_assessment_fingerprint,
    commit_request_fingerprint,
    stage_assessment_fingerprint,
    stage_request_fingerprint,
    push_assessment_fingerprint,
    push_request_fingerprint,
)
from voscus.guarded_git.models import (
    GitActionRequest,
    GitCommitRequest,
    GitOperation,
    GitPreflightAssessment,
    GitPushRequest,
    GitStageRequest,
    StageObservation,
)
from voscus.guarded_git.observations import observe_commit, observe_push
from voscus.guarded_git.repository import GitRepositoryInspector

__all__ = ["assess"]

_ACTION_TYPE = "code_write"
_EXECUTION_SCOPE = "repository"
_HEADS_PREFIX = "refs/heads/"
_MAX_MESSAGE_BYTES = 65_536
_MAX_STAGE_PATHS = 50


def assess(
    request: GitActionRequest,
    actor: ActorIdentity,
    config: GuardedGitConfig,
    *,
    inspector: GitRepositoryInspector,
) -> GitPreflightAssessment:
    """Run structural checks and return the consolidated preflight assessment."""
    repo_root = _require_repository(config, inspector)
    unsafe_config, config_unknown = inspector.unsafe_transport_configuration(repo_root)
    if config_unknown:
        raise CorruptRepositoryError(detail="Git configuration is unverifiable")
    if unsafe_config:
        raise UnsafeGitConfigurationError()
    branch = _require_branch(inspector, repo_root)

    if isinstance(request, GitStageRequest):
        return _assess_stage(request, actor, config, repo_root, branch)
    if isinstance(request, GitCommitRequest):
        return _assess_commit(request, actor, config, inspector, repo_root, branch)
    if isinstance(request, GitPushRequest):
        return _assess_push(request, actor, config, inspector, repo_root, branch)
    raise UnsupportedGitOperationError(detail="unknown git request type")


def _require_repository(
    config: GuardedGitConfig, inspector: GitRepositoryInspector
) -> str:
    detected, repo_root, unknown = inspector.repository_root(str(config.workspace_root))
    if unknown:
        raise CorruptRepositoryError()
    if not detected or repo_root is None:
        raise NotARepositoryError()
    workspace = os.path.normcase(os.path.realpath(str(config.workspace_root)))
    resolved_root = os.path.normcase(os.path.realpath(repo_root))
    if resolved_root != workspace and not resolved_root.startswith(workspace + os.sep):
        # The repository extends above the governed workspace — fail closed.
        raise RepositoryEscapeError()
    return repo_root


def _require_branch(inspector: GitRepositoryInspector, repo_root: str) -> str:
    branch, detached, unknown = inspector.current_branch(repo_root)
    if unknown:
        raise CorruptRepositoryError(detail="the current branch could not be determined")
    if detached or branch is None:
        raise DetachedHeadError()
    return branch


def _assess_commit(  # pylint: disable=too-many-arguments
    request: GitCommitRequest, actor: ActorIdentity, config: GuardedGitConfig,
    inspector: GitRepositoryInspector, repo_root: str, branch: str,
) -> GitPreflightAssessment:
    if request.allow_empty:
        raise UnsupportedGitOperationError(detail="--allow-empty is not supported")
    _validate_message(request.message)

    observation = observe_commit(request, config, inspector, repo_root=repo_root, branch=branch)
    if request.amend and observation.unborn:
        raise UnsupportedGitOperationError(detail="nothing to amend on an unborn branch")
    if not request.amend and observation.files_changed == 0:
        raise NoStagedChangesError()

    warnings = _commit_warnings(observation)
    return GitPreflightAssessment(
        operation=GitOperation.COMMIT, actor_id=actor.actor_id,
        action_type=_ACTION_TYPE, execution_scope=_EXECUTION_SCOPE,
        repository_root=repo_root, request=request,
        request_fingerprint=commit_request_fingerprint(request),
        assessment_fingerprint=commit_assessment_fingerprint(observation),
        warnings=warnings, commit=observation,
    )


def _assess_push(  # pylint: disable=too-many-arguments
    request: GitPushRequest, actor: ActorIdentity, config: GuardedGitConfig,
    inspector: GitRepositoryInspector, repo_root: str, branch: str,
) -> GitPreflightAssessment:
    _ = branch
    _validate_push_shape(request, config)
    observation = observe_push(request, config, inspector, repo_root=repo_root)
    if request.force_with_lease and observation.update.lease_matches is False:
        raise PreflightStaleError(
            detail="force-with-lease expectation does not match the remote tip"
        )
    warnings = _push_warnings(observation)
    return GitPreflightAssessment(
        operation=GitOperation.PUSH, actor_id=actor.actor_id,
        action_type=_ACTION_TYPE, execution_scope=_EXECUTION_SCOPE,
        repository_root=repo_root, request=request,
        request_fingerprint=push_request_fingerprint(request),
        assessment_fingerprint=push_assessment_fingerprint(observation),
        warnings=warnings, push=observation,
    )


def _validate_push_shape(request: GitPushRequest, config: GuardedGitConfig) -> None:
    if len(request.updates) != 1:
        raise UnsupportedGitOperationError(
            detail="exactly one branch update per push is supported in Phase 3"
        )
    update = request.updates[0]
    if update.source_ref is None:
        raise UnsupportedGitOperationError(detail="branch/ref deletion is not supported")
    destination = canonicalize_ref(update.destination_ref)
    if not destination.startswith(_HEADS_PREFIX):
        raise UnsupportedGitOperationError(
            detail="only branch (refs/heads/*) pushes are supported"
        )
    if "://" in request.remote or "@" in request.remote or request.remote.startswith("-"):
        raise UnsupportedGitOperationError(detail="the remote must be a configured name")
    if not config.is_remote_allowed(request.remote):
        raise RemoteNotConfiguredError()
    _validate_ref(update.source_ref)
    _validate_ref(destination)


def _validate_message(message: str) -> None:
    if not message or not message.strip():
        raise InvalidGitArgumentError(detail="a non-empty commit message is required")
    if "\x00" in message:
        raise InvalidGitArgumentError(detail="the commit message contains a NUL byte")
    if len(message.encode("utf-8")) > _MAX_MESSAGE_BYTES:
        raise InvalidGitArgumentError(detail="the commit message is too large")


def _validate_ref(ref: str) -> None:
    """Conservative ``git check-ref-format``-style validation (fail closed)."""
    if not ref or ref.startswith("-"):
        raise InvalidGitArgumentError(detail="a ref must not be empty or option-like")
    if any(ch in ref for ch in ("\x00", "\n", "\r", " ", "\t", "~", "^", ":", "?", "*", "[", "\\")):
        raise InvalidGitArgumentError(detail="the ref contains an invalid character")
    if ".." in ref or "@{" in ref or ref.endswith("/") or ref.endswith(".lock"):
        raise InvalidGitArgumentError(detail="the ref has an invalid form")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in ref):
        raise InvalidGitArgumentError(detail="the ref contains a control character")


def _commit_warnings(observation) -> tuple[str, ...]:
    warnings: list[str] = []
    if observation.large_commit:
        warnings.append("The commit changes a large number of files.")
    if observation.sensitive_files:
        warnings.append("The commit touches sensitive paths.")
    if observation.history_rewrite:
        warnings.append("An amend rewrites the most recent commit.")
    if observation.unborn:
        warnings.append("This is the first commit on the branch.")
    return tuple(warnings)


def _push_warnings(observation) -> tuple[str, ...]:
    update = observation.update
    warnings: list[str] = []
    if update.protected_branch:
        warnings.append("The push targets a protected branch.")
    if update.force_intent:
        warnings.append("The push declares force intent.")
    if update.non_fast_forward:
        warnings.append("The push is not a fast-forward (rewrites remote history).")
    if update.remote_unverified:
        warnings.append("The remote state could not be verified.")
    if update.lease_unknown:
        warnings.append("The force-with-lease expectation could not be verified.")
    if update.new_branch:
        warnings.append("The push creates a new remote branch.")
    if observation.large_push:
        warnings.append("The push contains a large number of commits.")
    return tuple(warnings)
def _assess_stage(  # pylint: disable=too-many-locals
    request: GitStageRequest, actor: ActorIdentity, config: GuardedGitConfig,
    repo_root: str, branch: str,
) -> GitPreflightAssessment:
    if not request.paths or len(request.paths) > _MAX_STAGE_PATHS:
        raise InvalidGitArgumentError(detail="stage requires between 1 and 50 paths")
    root = Path(repo_root).resolve()
    if not (root / ".git").is_dir():
        raise UnsupportedGitOperationError(
            detail="stage requires a normal repository metadata directory"
        )
    observed: list[tuple[str, str, str]] = []
    for raw in request.paths:
        if not raw or raw.startswith("-") or "\x00" in raw or "\\" in raw:
            raise InvalidGitArgumentError(detail="stage path is invalid")
        relative = Path(raw)
        if relative.is_absolute() or ".." in relative.parts or raw in {".git", ".voscus"}:
            raise InvalidGitArgumentError(detail="stage path escapes or targets protected state")
        target = (root / relative).resolve()
        try:
            target.relative_to(root)
        except ValueError as exc:
            raise RepositoryEscapeError() from exc
        if not target.is_file() or target.is_symlink():
            raise InvalidGitArgumentError(detail="stage supports existing regular files only")
        content = target.read_bytes()
        mode = "100755" if os.access(target, os.X_OK) else "100644"
        normalized = relative.as_posix()
        observed.append((normalized, hashlib.sha256(content).hexdigest(), mode))
    if len({path for path, _digest, _mode in observed}) != len(observed):
        raise InvalidGitArgumentError(detail="stage paths must be unique")
    index_path = root / ".git" / "index"
    index_bytes = index_path.read_bytes() if index_path.exists() else b""
    sensitive = tuple(
        path for path, _digest, _mode in observed
        if classify(path, config.files_config).sensitive
    )
    observation = StageObservation(
        branch=branch, index_sha256=hashlib.sha256(index_bytes).hexdigest(),
        files=tuple(observed), sensitive_files=sensitive,
    )
    return GitPreflightAssessment(
        operation=GitOperation.STAGE, actor_id=actor.actor_id,
        action_type=_ACTION_TYPE, execution_scope=_EXECUTION_SCOPE,
        repository_root=repo_root, request=request,
        request_fingerprint=stage_request_fingerprint(request),
        assessment_fingerprint=stage_assessment_fingerprint(observation),
        warnings=("Staging modifies the repository index.",), stage=observation,
    )
