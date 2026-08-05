"""Read-only, operation-specific verification of ambiguous GitHub outcomes.

The verifier owns a credentialed ``GitHubClient`` and issues only fixed GETs.
It never retries a mutation and never accepts an operator's description of
remote state as proof. A submitted evidence digest must match the verifier's
fresh, canonical safe observation and the proposed terminal outcome.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Callable

from voscus.github_gateway.client import GitHubApiResponse, GitHubClient
from voscus.github_gateway.config import GitHubGatewayConfig, canonical_repository
from voscus.github_gateway.errors import GitHubUpstreamError
from voscus.github_gateway.repository import (
    validate_branch,
    validate_content_path,
    validate_ref_name,
    validate_tag,
    validate_workflow_id,
)
from voscus.github_gateway.models import WORKFLOW_RUN_NAME_PREFIX

__all__ = ["GitHubEvidenceVerifier", "GitHubStateEvidence"]

_VERIFIER_ID = "github-read-verifier-v1"


@dataclass(frozen=True, kw_only=True)
class GitHubStateEvidence:
    """One canonical, content-safe observation made directly from GitHub."""

    outcome: str
    reference: str
    digest: str
    observed_at: str
    state: dict[str, Any]

    def descriptor(self) -> dict[str, str]:
        return {
            "source": "github_api", "reference": self.reference,
            "observed_at": self.observed_at, "digest": self.digest,
        }


class GitHubEvidenceVerifier:
    """Attest terminal GitHub state using operation-specific read-only queries."""

    def __init__(
        self, client: GitHubClient, config: GitHubGatewayConfig, *,
        clock: Callable[[], datetime] | None = None,
        max_descriptor_age_seconds: int = 300,
    ) -> None:
        self._client = client
        self._config = config
        self._clock = clock or (lambda: datetime.now(UTC))
        self._max_age = timedelta(seconds=max_descriptor_age_seconds)

    @property
    def verifier_id(self) -> str:
        """Stable provenance identifier safe to persist in recovery evidence."""
        return _VERIFIER_ID

    def __call__(self, *, evidence: dict[str, str], context: dict[str, Any]) -> str | None:
        if context.get("ledger_source") != "github":
            return None
        observed_at = _parse_time(evidence.get("observed_at"))
        now = self._clock()
        if (
            evidence.get("source") != "github_api" or observed_at is None
            or observed_at < now - self._max_age
            or observed_at > now + timedelta(seconds=60)
        ):
            return None
        observation = self.inspect(context)
        if observation is None:
            return None
        if (
            observation.outcome != context.get("proposed_outcome")
            or evidence.get("reference") != observation.reference
            or evidence.get("digest") != observation.digest
        ):
            return None
        return _VERIFIER_ID

    def inspect(self, context: dict[str, Any]) -> GitHubStateEvidence | None:
        """Read GitHub once and return conclusive safe state, or ``None``."""
        repository = canonical_repository(str(context.get("repository") or ""))
        if not self._config.is_repository_allowed(repository):
            return None
        operation = str(context.get("operation") or "").removeprefix("github.")
        desired = context.get("desired_state")
        if not isinstance(desired, dict):
            return None
        desired = {
            **desired,
            "external_correlation_id": context.get("external_correlation_id"),
        }
        owner, repo = repository.split("/", 1)
        handlers = {
            "create_pull_request": self._create_pull_request,
            "update_pull_request": self._update_pull_request,
            "merge_pull_request": self._merge_pull_request,
            "delete_branch": self._delete_branch,
            "update_repository_content": self._update_content,
            "create_release": self._create_release,
            "trigger_workflow": self._trigger_workflow,
        }
        handler = handlers.get(operation)
        if handler is None:
            return None
        outcome_state = handler(owner, repo, desired)
        if outcome_state is None:
            return None
        outcome, state, resource = outcome_state
        reference = f"github:{repository}:{operation}:{resource}"
        digest = _digest({"reference": reference, "outcome": outcome, "state": state})
        return GitHubStateEvidence(
            outcome=outcome, reference=reference, digest=digest,
            observed_at=self._clock().isoformat(), state=state,
        )

    def _create_pull_request(self, owner, repo, desired):
        head, base = desired.get("head"), desired.get("base")
        if (
            not isinstance(head, str) or not isinstance(base, str)
            or desired.get("preflight_open_match_count") != 0
            or not _safe_pull_refs(head, base)
        ):
            return None
        correlation = _correlation_id(desired.get("external_correlation_id"), "pull")
        if correlation is not None:
            response = self._client.get_pull_request(owner, repo, correlation)
            data = _success_json(response, expected_type=dict, allow_not_found=True)
            candidates = [] if data is None else [data]
        else:
            query_head = head if ":" in head else f"{owner}:{head}"
            response = self._client.list_pull_requests(
                owner, repo, head=query_head, base=base,
            )
            candidates = _success_json(response, expected_type=list)
        matches = [item for item in candidates if _pull_matches(item, desired)]
        if len(matches) != 1:
            return None
        number = _positive_int(matches[0].get("number"))
        if number is None:
            return None
        state = {"pull_number": number, "head": head, "base": base,
                 "draft": desired.get("draft"),
                 "head_sha": desired.get("expected_head_sha")}
        return "succeeded", state, f"pull/{number}"

    def _update_pull_request(self, owner, repo, desired):
        number = _positive_int(desired.get("pull_number"))
        if number is None:
            return None
        response = self._client.get_pull_request(owner, repo, number)
        data = _success_json(response, expected_type=dict, allow_not_found=True)
        if data is None:
            return None
        checks = []
        if desired.get("state") is not None:
            checks.append(data.get("state") == desired["state"])
        if desired.get("base") is not None:
            base = data.get("base") if isinstance(data.get("base"), dict) else {}
            checks.append(base.get("ref") == desired["base"])
        if desired.get("title_requested") is True:
            checks.append(_text_digest(data.get("title")) == desired.get("title_sha256"))
        if desired.get("body_requested") is True:
            checks.append(_text_digest(data.get("body")) == desired.get("body_sha256"))
        if not checks or not all(checks):
            return None
        return "succeeded", {"pull_number": number, "matched_fields": len(checks)}, f"pull/{number}"

    def _merge_pull_request(self, owner, repo, desired):
        number = _positive_int(desired.get("pull_number"))
        expected = desired.get("expected_head_sha")
        if number is None or not isinstance(expected, str):
            return None
        response = self._client.get_pull_request(owner, repo, number)
        data = _success_json(response, expected_type=dict, allow_not_found=True)
        if data is None:
            return None
        head = data.get("head") if isinstance(data.get("head"), dict) else {}
        if data.get("merged") is not True or head.get("sha") != expected:
            return None
        state = {"pull_number": number, "merged": True, "head_sha": expected}
        return "succeeded", state, f"pull/{number}"

    def _delete_branch(self, owner, repo, desired):
        branch = desired.get("branch")
        expected = desired.get("expected_sha")
        if not isinstance(branch, str) or not isinstance(expected, str):
            return None
        if not _safe_branch(branch):
            return None
        response = self._client.get_branch(owner, repo, branch)
        if response.status_code == 404:
            return "succeeded", {"branch": branch, "exists": False}, f"branch/{branch}"
        data = _success_json(response, expected_type=dict)
        commit = data.get("commit") if isinstance(data.get("commit"), dict) else {}
        if commit.get("sha") == expected:
            state = {"branch": branch, "exists": True, "sha": expected}
            return "failed", state, f"branch/{branch}"
        return None

    def _update_content(self, owner, repo, desired):
        path, branch = desired.get("path"), desired.get("branch")
        expected_digest = desired.get("content_sha256")
        if not all(isinstance(value, str) for value in (path, branch, expected_digest)):
            return None
        if not _safe_content_location(path, branch):
            return None
        response = self._client.get_content(owner, repo, path, branch)
        data = _success_json(response, expected_type=dict, allow_not_found=True)
        if data is None or data.get("encoding") != "base64":
            return None
        try:
            encoded = "".join(str(data.get("content", "")).split())
            content = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError):
            return None
        if hashlib.sha256(content).hexdigest() != expected_digest:
            return None
        state = {"path": path, "branch": branch, "content_sha256": expected_digest}
        return "succeeded", state, f"contents/{path}@{branch}"

    def _create_release(self, owner, repo, desired):
        tag = desired.get("tag_name")
        if not isinstance(tag, str) or not _safe_tag(tag):
            return None
        response = self._client.get_release_by_tag(owner, repo, tag)
        data = _success_json(response, expected_type=dict, allow_not_found=True)
        if data is None:
            return None
        checks = (
            data.get("tag_name") == tag,
            data.get("target_commitish") == desired.get("target_commitish"),
            data.get("draft") is desired.get("draft"),
            data.get("prerelease") is desired.get("prerelease"),
        )
        if not all(checks):
            return None
        state = {"tag_name": tag, "id": data.get("id")}
        return "succeeded", state, f"release/{tag}"

    def _trigger_workflow(  # pylint: disable=too-many-return-statements
        self, owner, repo, desired,
    ):
        workflow_id, ref = desired.get("workflow_id"), desired.get("ref")
        run_id = _correlation_id(desired.get("external_correlation_id"), "workflow-run")
        correlation = _correlation_value(
            desired.get("external_correlation_id"), "workflow-correlation"
        )
        if not isinstance(workflow_id, str) or not isinstance(ref, str):
            return None
        if not _safe_workflow(workflow_id, ref):
            return None
        if run_id is not None:
            response = self._client.get_workflow_run(owner, repo, run_id)
            data = _success_json(response, expected_type=dict, allow_not_found=True)
            matches = (
                [] if data is None
                or not _workflow_run_matches(data, workflow_id, ref, run_id)
                else [data]
            )
        elif correlation is not None:
            if desired.get("workflow_correlation_id") != correlation:
                return None
            response = self._client.list_workflow_runs(
                owner, repo, workflow_id, branch=ref,
            )
            listing = _success_json(response, expected_type=dict)
            runs = listing.get("workflow_runs")
            if not isinstance(runs, list):
                raise GitHubUpstreamError(
                    detail="github workflow-run listing was malformed"
                )
            matches = [
                item for item in runs
                if _correlated_workflow_run_matches(
                    item, workflow_id, ref, correlation,
                )
            ]
        else:
            return None
        if len(matches) != 1:
            return None
        run_id = _positive_int(matches[0].get("id"))
        if run_id is None:
            return None
        state = {"workflow_run_id": run_id, "workflow_id": workflow_id,
                 "ref": ref, "event": "workflow_dispatch"}
        return "succeeded", state, f"workflow-run/{run_id}"


def _success_json(
    response: GitHubApiResponse, *, expected_type: type,
    allow_not_found: bool = False,
):
    if allow_not_found and response.status_code == 404:
        return None
    if not response.ok:
        raise GitHubUpstreamError(detail="github recovery read failed")
    if not isinstance(response.json, expected_type):
        raise GitHubUpstreamError(detail="github recovery response was malformed")
    return response.json


def _digest(value: dict[str, Any]) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _text_digest(value: Any) -> str | None:
    return hashlib.sha256(value.encode("utf-8")).hexdigest() if isinstance(value, str) else None


def _positive_int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)


def _safe_branch(value: str) -> bool:
    try:
        validate_branch(value)
    except ValueError:
        return False
    return "#" not in value


def _safe_tag(value: str) -> bool:
    try:
        validate_tag(value)
    except ValueError:
        return False
    return "#" not in value


def _safe_content_location(path: str, branch: str) -> bool:
    try:
        validate_content_path(path)
        validate_branch(branch)
    except ValueError:
        return False
    return not any(marker in path or marker in branch for marker in ("?", "#"))


def _safe_pull_refs(head: str, base: str) -> bool:
    try:
        validate_branch(base)
        if ":" in head:
            owner, separator, branch = head.partition(":")
            if not separator or not owner or any(char in owner for char in "/?#"):
                return False
            validate_branch(branch)
        else:
            validate_branch(head)
    except ValueError:
        return False
    return not any(marker in head or marker in base for marker in ("?", "#"))


def _pull_matches(data: Any, desired: dict[str, Any]) -> bool:
    if not isinstance(data, dict):
        return False
    head = data.get("head") if isinstance(data.get("head"), dict) else {}
    base = data.get("base") if isinstance(data.get("base"), dict) else {}
    desired_head = desired.get("head")
    head_matches = (
        head.get("label") == desired_head
        if isinstance(desired_head, str) and ":" in desired_head
        else head.get("ref") == desired_head
    )
    return all((
        data.get("state") == "open",
        head_matches,
        base.get("ref") == desired.get("base"),
        data.get("draft") is desired.get("draft"),
        _text_digest(data.get("title")) == desired.get("title_sha256"),
        _text_digest(data.get("body")) == desired.get("body_sha256"),
        desired.get("expected_head_sha") is None
        or head.get("sha") == desired.get("expected_head_sha"),
    ))


def _correlation_id(value: Any, prefix: str) -> int | None:
    if not isinstance(value, str):
        return None
    marker = f"{prefix}:"
    if not value.startswith(marker):
        return None
    raw = value.removeprefix(marker)
    return int(raw) if raw.isascii() and raw.isdigit() and int(raw) > 0 else None


def _correlation_value(value: Any, prefix: str) -> str | None:
    if not isinstance(value, str):
        return None
    marker = f"{prefix}:"
    raw = value.removeprefix(marker) if value.startswith(marker) else ""
    if (
        not raw.startswith("vc_") or len(raw) != 67
        or any(char not in "0123456789abcdef" for char in raw[3:])
    ):
        return None
    return raw


def _safe_workflow(workflow_id: str, ref: str) -> bool:
    try:
        validate_workflow_id(workflow_id)
        validate_ref_name(ref)
    except ValueError:
        return False
    return not any(marker in workflow_id or marker in ref for marker in ("?", "#"))


def _workflow_run_matches(
    data: dict[str, Any], workflow_id: str, ref: str, run_id: int,
) -> bool:
    if data.get("id") != run_id or data.get("event") != "workflow_dispatch":
        return False
    if data.get("head_branch") != ref:
        return False
    if workflow_id.isdigit():
        return data.get("workflow_id") == int(workflow_id)
    path = data.get("path")
    if not isinstance(path, str):
        return False
    configured_path = path.split("@", 1)[0]
    return configured_path.rsplit("/", 1)[-1] == workflow_id


def _correlated_workflow_run_matches(
    data: Any, workflow_id: str, ref: str, correlation: str,
) -> bool:
    if not isinstance(data, dict):
        return False
    run_id = _positive_int(data.get("id"))
    if (
        run_id is None or data.get("event") != "workflow_dispatch"
        or data.get("head_branch") != ref
        or data.get("display_title") != f"{WORKFLOW_RUN_NAME_PREFIX}{correlation}"
    ):
        return False
    if workflow_id.isdigit():
        return data.get("workflow_id") == int(workflow_id)
    path = data.get("path")
    if not isinstance(path, str):
        return False
    return path.split("@", 1)[0].rsplit("/", 1)[-1] == workflow_id
