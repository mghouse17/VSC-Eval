"""Request + assessment fingerprints for the gateway.

Two SHA-256 hexdigests over canonical JSON. The **request** fingerprint binds the
safe caller intent (digests only — never raw content/inputs, R2); the **assessment**
fingerprint binds the observed drift-sensitive remote state, so a re-observation at
forward time that differs is rejected as stale. Neither ever includes raw content,
secret inputs, or the token.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from voscus.github_gateway.models import (
    CorrelationTrailerError,
    CreatePullRequest,
    CreateRelease,
    DeleteBranch,
    GitHubRequest,
    MergePullRequest,
    TriggerWorkflow,
    UpdatePullRequest,
    UpdateRepositoryContent,
)
from voscus.github_gateway.observations import (
    GitHubObservation,
    content_digest,
    message_digest,
)

__all__ = ["request_fingerprint", "assessment_fingerprint", "ledger_fingerprint"]


def _digest(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def request_fingerprint(observation: GitHubObservation) -> str:
    """Fingerprint the safe caller intent (digests, never raw values)."""
    return _digest(
        {
            "operation": observation.operation.value,
            "repository": observation.repository,
            "requested": observation.requested,
        }
    )


def assessment_fingerprint(observation: GitHubObservation) -> str:
    """Fingerprint the observed drift-sensitive remote state the capability binds."""
    return _digest(
        {
            "operation": observation.operation.value,
            "repository": observation.repository,
            "resource": observation.resource,
            "expected_remote": observation.expected_remote,
        }
    )


def ledger_fingerprint(request: GitHubRequest) -> str:
    """Pre-observation fingerprint of the safe request identity (idempotency key).

    Computed without any GitHub read so the ledger can be claimed atomically before
    normalize/decide. Content and workflow-input **values** enter only as digests.
    """
    return _digest(
        {
            "operation": request.operation.value,
            "repository": f"{request.owner}/{request.repository}",
            "identity": _request_identity(request),
        }
    )


def _message_identity(message: str) -> str:
    """A total identity digest for the commit message.

    ``ledger_fingerprint`` runs before any structural validation — it has to, so
    the ledger can be claimed atomically before the first GitHub read — so it
    must never raise. A message that violates the trailer contract is refused
    moments later at preflight; until then it only needs a stable identity that
    cannot collide with a valid one.
    """
    try:
        return message_digest(message)
    except CorrelationTrailerError:
        return "invalid:" + hashlib.sha256(
            repr(message).encode("utf-8")
        ).hexdigest()


def _request_identity(request: GitHubRequest) -> dict[str, Any]:  # pylint: disable=too-many-return-statements
    if isinstance(request, CreatePullRequest):
        return {"title": request.title, "head": request.head, "base": request.base,
                "draft": request.draft, "expected_head_sha": request.expected_head_sha}
    if isinstance(request, UpdatePullRequest):
        return {"pull_number": request.pull_number, "title": request.title,
                "body_present": request.body is not None, "state": request.state,
                "base": request.base}
    if isinstance(request, MergePullRequest):
        return {"pull_number": request.pull_number, "merge_method": request.merge_method,
                "expected_head_sha": request.expected_head_sha}
    if isinstance(request, DeleteBranch):
        return {"branch": request.branch, "expected_sha": request.expected_sha}
    if isinstance(request, UpdateRepositoryContent):
        # The commit message is part of what the caller asked for, so it binds
        # identity: reusing one key with a different message is a conflict, not a
        # replay. The digest is over the canonical form, and the server's own
        # correlation is deliberately absent — a value the server generates must
        # never change caller-intent identity.
        return {"path": request.path, "branch": request.branch,
                "expected_sha": request.expected_sha,
                "message_sha256": _message_identity(request.message),
                **content_digest(request.content)}
    if isinstance(request, TriggerWorkflow):
        return {"workflow_id": request.workflow_id, "ref": request.ref,
                "input_names": sorted(request.inputs.keys())}
    if isinstance(request, CreateRelease):
        return {"tag_name": request.tag_name, "target_commitish": request.target_commitish,
                "draft": request.draft, "prerelease": request.prerelease}
    raise AssertionError("unknown request type")
