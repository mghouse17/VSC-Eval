"""Independent, trusted GitHub observation per operation (D6, D11, R2).

Reads the security-relevant GitHub state via authorized gateway inspection (GETs),
derives the policy risk signals, and captures the **expected remote state** the
capability binds and the executor re-reads before mutating. Raw content and secret
workflow inputs never enter the observation — only digests/metadata (R2).
Unverifiable security-relevant state sets ``status_unknown`` (fail closed).
"""

# pylint: disable=mixed-line-endings

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, Mapping

import yaml

from voscus.github_gateway.client import GitHubApiResponse, GitHubClient
from voscus.github_gateway.config import GitHubGatewayConfig
from voscus.github_gateway.errors import ObservationUnavailableError
from voscus.github_gateway.models import (
    CreatePullRequest,
    CreateRelease,
    DeleteBranch,
    GitHubOperation,
    GitHubRequest,
    MergePullRequest,
    PullRequestChangedFile,
    TriggerWorkflow,
    UpdatePullRequest,
    UpdateRepositoryContent,
    WORKFLOW_CORRELATION_INPUT,
    WORKFLOW_RUN_NAME_PREFIX,
    canonical_commit_message,
)
from voscus.guarded_files.sensitivity import classify
from voscus.observers import ObserverLimits, TrustedObserverFindings, TrustedObserverService

__all__ = [
    "GitHubObservation", "observe", "content_digest", "message_digest",
    "stale_reason",
]

_SENSITIVE_CONFIG_PREFIXES = (".github/workflows/", ".github/", ".voscus/")
# ``classify`` only reads ``.protected_paths``; a minimal stand-in avoids
# constructing a filesystem config (no workspace/filesystem access occurs).
_SENSITIVITY_CONFIG = SimpleNamespace(protected_paths=())
_PR_FILE_STATUSES = frozenset({"added", "modified", "removed", "renamed"})
_PR_CONTENT_STATUSES = frozenset({"added", "modified", "renamed"})
_PR_FILES_PER_PAGE = 100


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class GitHubObservation:
    """Trusted, independently observed facts for one gateway operation."""

    operation: GitHubOperation
    repository: str
    resource: str
    signals: dict[str, Any] = field(default_factory=dict)     # policy inputs
    expected_remote: dict[str, Any] = field(default_factory=dict)  # bound + re-read
    requested: dict[str, Any] = field(default_factory=dict)   # safe caller intent
    warnings: tuple[str, ...] = ()
    observer: TrustedObserverFindings | None = None

    def to_metadata(self) -> dict[str, Any]:
        metadata = {
            "operation": self.operation.value,
            "repository": self.repository,
            "resource": self.resource,
            "signals": self.signals,
            "expected_remote": self.expected_remote,
        }
        if self.observer is not None:
            metadata["observer"] = self.observer.to_audit_metadata()
        return metadata


def content_digest(content: bytes) -> dict[str, Any]:
    """Return only safe digest/metadata for repository content (never the bytes)."""
    return {
        "content_sha256": hashlib.sha256(content).hexdigest(),
        "content_size": len(content),
        "content_type": "binary" if b"\x00" in content else "text",
    }


def message_digest(message: str) -> str:
    """Digest the CANONICAL commit message (never the raw text, never the bytes).

    Canonical, not raw, because recovery re-derives this digest from the message
    the provider stored after the correlation trailer has been stripped back off.
    Hashing the raw form would make that comparison fail for any caller whose
    message ended in a newline.
    """
    return hashlib.sha256(
        canonical_commit_message(message).encode("utf-8")
    ).hexdigest()


def _input_digests(inputs: Mapping[str, str]) -> dict[str, str]:
    """Redacted per-input digests (names + value digests only; never raw values)."""
    return {
        name: hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:16]
        for name, value in sorted(inputs.items())
    }


def _read(response: GitHubApiResponse) -> tuple[Any, bool, bool]:
    """Return (data, exists, unknown). 200 → (json, True, False); 404 → (None, False,
    False); anything else → (None, False, True) fail closed."""
    if response.ok:
        return response.json, True, False
    if response.status_code == 404:
        return None, False, False
    return None, False, True


def _parse_changed_file(raw: Any) -> PullRequestChangedFile:
    """Validate one safe changed-file metadata object from GitHub."""
    if not isinstance(raw, dict):
        raise ObservationUnavailableError(detail="GitHub returned invalid PR file metadata")
    path = raw.get("filename")
    status = raw.get("status")
    counts = (raw.get("additions"), raw.get("deletions"), raw.get("changes"))
    previous = raw.get("previous_filename")
    if (  # pylint: disable=too-many-boolean-expressions
        not isinstance(path, str) or not path or status not in _PR_FILE_STATUSES
        or any(not isinstance(value, int) or isinstance(value, bool) or value < 0
               for value in counts)
        or (previous is not None and (not isinstance(previous, str) or not previous))
        or (status == "renamed" and previous is None)
    ):
        raise ObservationUnavailableError(detail="GitHub returned invalid PR file metadata")
    return PullRequestChangedFile(
        path=path, status=status, additions=counts[0], deletions=counts[1],
        changes=counts[2], previous_path=previous,
    )


def _list_changed_files(
    request: MergePullRequest, client: GitHubClient, limits: ObserverLimits,
) -> tuple[tuple[PullRequestChangedFile, ...], bool]:
    """Read all PR-file pages up to one item beyond the configured safe bound."""
    files: list[PullRequestChangedFile] = []
    page = 1
    while True:
        response = client.list_pull_request_files(
            request.owner, request.repository, request.pull_number,
            page=page, per_page=_PR_FILES_PER_PAGE,
        )
        if not response.ok or not isinstance(response.json, list):
            raise ObservationUnavailableError(
                detail="the pull-request changed files could not be observed"
            )
        for raw in response.json:
            if len(files) >= limits.max_files:
                return tuple(files), True
            files.append(_parse_changed_file(raw))
        if len(response.json) < _PR_FILES_PER_PAGE:
            return tuple(files), False
        page += 1


def _decode_content_response(data: Any) -> tuple[bytes | None, bool]:
    """Return decoded ephemeral bytes and whether GitHub omitted inspectable content."""
    if not isinstance(data, dict):
        raise ObservationUnavailableError(detail="GitHub returned invalid repository content")
    if data.get("type", "file") != "file":
        raise ObservationUnavailableError(detail="the changed path is not a file")
    if data.get("encoding") != "base64" or not isinstance(data.get("content"), str):
        return None, True
    try:
        return base64.b64decode("".join(data["content"].split()), validate=True), False
    except (ValueError, TypeError) as exc:
        raise ObservationUnavailableError(
            detail="GitHub returned malformed repository content"
        ) from exc


def _collect_changed_content(
    request: MergePullRequest, client: GitHubClient,
    changed_files: tuple[PullRequestChangedFile, ...], head_sha: str,
) -> tuple[tuple[tuple[str, str, bytes], ...], bool]:
    content: list[tuple[str, str, bytes]] = []
    omitted = False
    for changed in changed_files:
        if changed.status not in _PR_CONTENT_STATUSES:
            continue
        response = client.get_content(
            request.owner, request.repository, changed.path, head_sha
        )
        if not response.ok:
            raise ObservationUnavailableError(
                detail="changed pull-request content could not be observed"
            )
        decoded, was_omitted = _decode_content_response(response.json)
        omitted = omitted or was_omitted
        if decoded is not None:
            content.append((changed.path, changed.status, decoded))
    return tuple(content), omitted


def _pr_identity(pr: Any, request: MergePullRequest) -> tuple[dict, dict, str, str, str | None]:
    """Validate and return trusted same-repository open-PR identity fields."""
    if not isinstance(pr, dict) or pr.get("state") != "open" or pr.get("merged") is True:
        raise ObservationUnavailableError(detail="the pull request is not open")
    head = pr.get("head") if isinstance(pr.get("head"), dict) else {}
    base = pr.get("base") if isinstance(pr.get("base"), dict) else {}
    head_repo = head.get("repo") if isinstance(head.get("repo"), dict) else {}
    head_sha = head.get("sha")
    base_ref = base.get("ref")
    base_sha = base.get("sha")
    expected_repo = f"{request.owner}/{request.repository}".lower()
    if str(head_repo.get("full_name", "")).lower() != expected_repo:
        raise ObservationUnavailableError(detail="cross-repository pull requests are unsupported")
    if not isinstance(head_sha, str) or not head_sha:
        raise ObservationUnavailableError(detail="the pull request has no usable head SHA")
    if not isinstance(base_ref, str) or not base_ref:
        raise ObservationUnavailableError(detail="the pull request has no usable base branch")
    if base_sha is not None and not isinstance(base_sha, str):
        raise ObservationUnavailableError(detail="the pull request has an invalid base SHA")
    return head, base, head_sha, base_ref, base_sha


def observe(
    request: GitHubRequest, config: GitHubGatewayConfig, client: GitHubClient
) -> GitHubObservation:
    """Dispatch to the per-operation observer."""
    handlers = {
        GitHubOperation.CREATE_PULL_REQUEST: _observe_create_pr,
        GitHubOperation.UPDATE_PULL_REQUEST: _observe_update_pr,
        GitHubOperation.MERGE_PULL_REQUEST: _observe_merge_pr,
        GitHubOperation.DELETE_BRANCH: _observe_delete_branch,
        GitHubOperation.UPDATE_REPOSITORY_CONTENT: _observe_content,
        GitHubOperation.TRIGGER_WORKFLOW: _observe_workflow,
        GitHubOperation.CREATE_RELEASE: _observe_release,
    }
    return handlers[request.operation](request, config, client)


def _repo(request: GitHubRequest) -> str:
    return f"{request.owner}/{request.repository}"


def _observe_create_pr(  # pylint: disable=too-many-locals
    request: CreatePullRequest, config: GitHubGatewayConfig, client: GitHubClient
) -> GitHubObservation:
    query_head = request.head if ":" in request.head else f"{request.owner}:{request.head}"
    data, exists, unknown = _read(client.list_pull_requests(
        request.owner, request.repository, head=query_head, base=request.base,
    ))
    valid_listing = exists and isinstance(data, list)
    matches = data if valid_listing else []
    head_sha = None
    head_unknown = False
    if request.expected_head_sha is not None:
        head_branch = request.head.partition(":")[2] if ":" in request.head else request.head
        branch_data, branch_exists, head_unknown = _read(client.get_branch(
            request.owner, request.repository, head_branch,
        ))
        commit = branch_data.get("commit", {}) if isinstance(branch_data, dict) else {}
        head_sha = commit.get("sha") if branch_exists else None
    protected = config.is_protected_branch(request.base)
    cross_repo = ":" in request.head  # "owner:branch" denotes a fork head
    signals = {
        "operation": "create_pull_request",
        "protected_base": protected,
        "cross_repo_head": cross_repo,
        "draft": request.draft,
        "duplicate_pull": bool(matches),
        "status_unknown": unknown or not valid_listing,
        "head_status_unknown": head_unknown,
        "head_sha_stale": (
            request.expected_head_sha is not None
            and (head_unknown or head_sha != request.expected_head_sha)
        ),
    }
    return GitHubObservation(
        operation=request.operation, repository=_repo(request),
        resource=f"pull:{request.head}->{request.base}", signals=signals,
        requested={"title_present": bool(request.title), "draft": request.draft,
                   "expected_head_sha": request.expected_head_sha},
        expected_remote={"base": request.base, "open_match_count": len(matches),
                         "observed_head_sha": head_sha},
    )


def _observe_update_pr(
    request: UpdatePullRequest, config: GitHubGatewayConfig, client: GitHubClient
) -> GitHubObservation:
    data, exists, unknown = _read(client.get_pull_request(
        request.owner, request.repository, request.pull_number
    ))
    pr = data if isinstance(data, dict) else {}
    head = pr.get("head") if isinstance(pr.get("head"), dict) else {}
    observed_head_sha = head.get("sha") if exists else None
    changing_base = request.base is not None
    closing = request.state == "closed"
    reopening = request.state == "open" and pr.get("state") == "closed"
    signals = {
        "operation": "update_pull_request",
        "base_change": changing_base,
        "pr_closing": closing,
        "pr_reopening": reopening,
        "protected_base": config.is_protected_branch(request.base) if changing_base else False,
        "status_unknown": unknown or not exists,
    }
    # The head goes into expected_remote, which the assessment fingerprint binds
    # and the executor re-derives immediately before dispatch. A head that moved
    # after observation therefore fails closed as stale — the same protection
    # create and merge already have — even though a head SHA can never attribute
    # a metadata change to the operation that made it.
    return GitHubObservation(
        operation=request.operation, repository=_repo(request),
        resource=f"pull/{request.pull_number}", signals=signals,
        requested={"fields": sorted(
            k for k in ("title", "body", "state", "base")
            if getattr(request, k) is not None
        )},
        expected_remote={"pull_number": request.pull_number,
                         "observed_head_sha": observed_head_sha},
    )


def _observe_merge_pr(  # pylint: disable=too-many-locals
    request: MergePullRequest, config: GitHubGatewayConfig, client: GitHubClient
) -> GitHubObservation:
    data, exists, unknown = _read(client.get_pull_request(
        request.owner, request.repository, request.pull_number
    ))
    if unknown or not exists:
        raise ObservationUnavailableError(detail="the pull request could not be observed")
    pr = data if isinstance(data, dict) else None
    _head, _base, observed_head_sha, base_ref, base_sha = _pr_identity(pr, request)
    signals = {
        "operation": "merge_pull_request",
        "protected_base": config.is_protected_branch(base_ref) if base_ref else False,
        "not_mergeable": pr.get("mergeable") is False,  # type: ignore[union-attr]
        "draft": bool(pr.get("draft")),  # type: ignore[union-attr]
        "head_sha_stale": observed_head_sha != request.expected_head_sha,
        "status_unknown": False,
    }
    expected_remote = {
        "observed_head_sha": observed_head_sha,
        "observed_base_ref": base_ref,
        "observed_base_sha": base_sha,
        "base_protected": signals["protected_base"],
    }
    observer = None
    if not signals["head_sha_stale"]:
        limits = ObserverLimits.from_config()
        changed_files, pagination_truncated = _list_changed_files(request, client, limits)
        content, provider_omitted = _collect_changed_content(
            request, client, changed_files, observed_head_sha
        )
        refreshed, refreshed_exists, refreshed_unknown = _read(client.get_pull_request(
            request.owner, request.repository, request.pull_number
        ))
        if refreshed_unknown or not refreshed_exists:
            raise ObservationUnavailableError(
                detail="the pull request changed while content was observed"
            )
        _rh, _rb, refreshed_head_sha, refreshed_base_ref, refreshed_base_sha = _pr_identity(
            refreshed, request
        )
        if (
            refreshed_head_sha != observed_head_sha
            or refreshed_base_ref != base_ref
            or refreshed_base_sha != base_sha
        ):
            raise ObservationUnavailableError(
                detail="the pull request changed while content was observed"
            )
        observer = TrustedObserverService(limits).inspect_pull_request_content(
            files=content,
            changed_paths=(item.path for item in changed_files),
            deleted_files=sum(item.status == "removed" for item in changed_files),
            pre_truncated=pagination_truncated or provider_omitted,
            pre_stop_reason=(
                "max_files" if pagination_truncated else
                "max_bytes" if provider_omitted else None
            ),
        )
        expected_remote.update({
            "changed_file_count": observer.files_changed,
            "content_observation_sha256": observer.content_digest,
            "content_scan_complete": not observer.scan_truncated,
        })
    return GitHubObservation(
        operation=request.operation, repository=_repo(request),
        resource=f"pull/{request.pull_number}", signals=signals,
        requested={"merge_method": request.merge_method,
                   "expected_head_sha": request.expected_head_sha},
        expected_remote=expected_remote,
        observer=observer,
    )


def _observe_delete_branch(
    request: DeleteBranch, config: GitHubGatewayConfig, client: GitHubClient
) -> GitHubObservation:
    data, exists, unknown = _read(client.get_branch(
        request.owner, request.repository, request.branch
    ))
    branch = data if isinstance(data, dict) else {}
    commit = branch.get("commit", {}) if isinstance(branch.get("commit"), dict) else {}
    observed_sha = commit.get("sha")
    repo_data, _re, repo_unknown = _read(client.get_repository(request.owner, request.repository))
    default_branch = repo_data.get("default_branch") if isinstance(repo_data, dict) else None
    signals = {
        "operation": "delete_branch",
        "protected_branch": config.is_protected_branch(request.branch),
        "default_branch": request.branch == default_branch,
        "sha_stale": observed_sha != request.expected_sha,
        "status_unknown": unknown or repo_unknown or not exists,
    }
    return GitHubObservation(
        operation=request.operation, repository=_repo(request),
        resource=f"branch/{request.branch}", signals=signals,
        requested={"branch": request.branch, "expected_sha": request.expected_sha},
        expected_remote={"observed_branch_sha": observed_sha,
                         "default_branch": signals["default_branch"]},
    )


def _observe_content(
    request: UpdateRepositoryContent, config: GitHubGatewayConfig, client: GitHubClient
) -> GitHubObservation:
    data, exists, unknown = _read(client.get_content(
        request.owner, request.repository, request.path, request.branch
    ))
    current = data if isinstance(data, dict) else {}
    observed_blob_sha = current.get("sha")
    sensitivity = classify(request.path, _SENSITIVITY_CONFIG).sensitive
    config_path = any(request.path.startswith(p) for p in _SENSITIVE_CONFIG_PREFIXES)
    digest = content_digest(request.content)
    observer = TrustedObserverService(ObserverLimits.from_config()).inspect_file_write(
        path=request.path, content=request.content
    )
    content_stale = (
        (request.expected_sha is not None and observed_blob_sha != request.expected_sha)
        or (request.expected_sha is None and exists)
    )
    signals = {
        "operation": "update_repository_content",
        "protected_branch": config.is_protected_branch(request.branch),
        "sensitive_path": bool(sensitivity),
        "config_path": config_path,
        "overwrite": exists,
        "binary_content": digest["content_type"] == "binary",
        "content_stale": content_stale,
        "status_unknown": unknown,
    }
    return GitHubObservation(
        operation=request.operation, repository=_repo(request),
        resource=f"contents/{request.path}",
        signals=signals,
        requested={"path": request.path, "branch": request.branch, **digest},
        expected_remote={"observed_blob_sha": observed_blob_sha,
                         "content_sha256": digest["content_sha256"]},
        observer=observer,
    )


def _observe_workflow(
    request: TriggerWorkflow, config: GitHubGatewayConfig, client: GitHubClient
) -> GitHubObservation:
    data, exists, unknown = _read(client.get_workflow(
        request.owner, request.repository, request.workflow_id
    ))
    content, content_exists, content_unknown = _read(client.get_content(
        request.owner, request.repository,
        f".github/workflows/{request.workflow_id}", request.ref,
    ))
    workflow = data if isinstance(data, dict) else {}
    name = str(workflow.get("name", "")).lower()
    production = any(token in name for token in ("deploy", "release", "prod", "production"))
    correlation_contract = _workflow_correlation_contract(content)
    signals = {
        "operation": "trigger_workflow",
        "deployment_workflow": production,
        "protected_ref": config.is_protected_branch(request.ref),
        "status_unknown": (
            unknown or not exists or content_unknown or not content_exists
        ),
        "correlation_contract": correlation_contract,
    }
    return GitHubObservation(
        operation=request.operation, repository=_repo(request),
        resource=f"workflow/{request.workflow_id}", signals=signals,
        requested={"workflow_id": request.workflow_id, "ref": request.ref,
                   "input_names": sorted(request.inputs.keys()),
                   "input_digests": _input_digests(request.inputs)},
        expected_remote={
            "workflow_id": request.workflow_id,
            "correlation_contract": correlation_contract,
        },
    )


def _workflow_correlation_contract(content: Any) -> bool:
    if not isinstance(content, dict) or content.get("encoding") != "base64":
        return False
    try:
        encoded = "".join(str(content.get("content", "")).split())
        document = base64.b64decode(encoded, validate=True).decode("utf-8")
        loaded = yaml.load(document, Loader=yaml.BaseLoader)  # nosec B506 - safe scalar loader
    except (ValueError, UnicodeDecodeError, yaml.YAMLError):
        return False
    if not isinstance(loaded, dict):
        return False
    triggers = loaded.get("on", {})
    dispatch = (
        triggers.get("workflow_dispatch", {}) if isinstance(triggers, dict) else {}
    )
    inputs = dispatch.get("inputs", {}) if isinstance(dispatch, dict) else {}
    correlation = (
        inputs.get(WORKFLOW_CORRELATION_INPUT, {})
        if isinstance(inputs, dict) else {}
    )
    expected_name = f"{WORKFLOW_RUN_NAME_PREFIX}${{{{ inputs.{WORKFLOW_CORRELATION_INPUT} }}}}"
    return (
        isinstance(correlation, dict)
        and correlation.get("required") == "true"
        and correlation.get("type") == "string"
        and loaded.get("run-name") == expected_name
    )


def _observe_release(
    request: CreateRelease, config: GitHubGatewayConfig, client: GitHubClient
) -> GitHubObservation:
    _data, exists, unknown = _read(client.get_release_by_tag(
        request.owner, request.repository, request.tag_name
    ))
    public = not request.draft and not request.prerelease
    signals = {
        "operation": "create_release",
        "public_release": public,
        "prerelease": request.prerelease,
        "draft_release": request.draft,
        "protected_tag": config.is_protected_tag(request.tag_name),
        "duplicate_release": exists,
        "status_unknown": unknown,
    }
    return GitHubObservation(
        operation=request.operation, repository=_repo(request),
        resource=f"release/{request.tag_name}", signals=signals,
        requested={"tag_name": request.tag_name, "target_commitish": request.target_commitish,
                   "draft": request.draft, "prerelease": request.prerelease},
        expected_remote={"tag_exists": exists},
    )


def stale_reason(observation: GitHubObservation) -> str | None:
    """Return a lease-drift reason if the caller's expected state no longer holds.

    Used by the executor's pre-forward revalidation (in addition to the assessment
    fingerprint) so a broken caller lease never forwards.
    """
    signals = observation.signals
    for key in ("head_sha_stale", "sha_stale", "content_stale"):
        if signals.get(key):
            return key
    if observation.operation is GitHubOperation.CREATE_RELEASE and signals.get(
        "duplicate_release"
    ):
        return "duplicate_release"
    return None
