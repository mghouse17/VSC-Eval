"""Server-computed request and assessment fingerprints for guarded git.

Two SHA-256 hexdigests over canonical, sorted, compact JSON. The **request**
fingerprint binds the exact caller intent; the **assessment** fingerprint binds
the security-relevant observed state — for a commit the approved staged tree +
HEAD + message digest + amend flag (R4); for a push the source OID + Voscus's
trusted ``approved_remote_oid`` + classification (R1/R2). The executor refuses to
run if either differs from a freshly recomputed value (TOCTOU).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from voscus.guarded_git.models import (
    CommitObservation,
    GitStageRequest,
    StageObservation,
    GitCommitRequest,
    GitPushRequest,
    PushObservation,
    message_digest,
)

__all__ = [
    "commit_request_fingerprint",
    "stage_request_fingerprint",
    "stage_assessment_fingerprint",
    "commit_assessment_fingerprint",
    "push_request_fingerprint",
    "push_assessment_fingerprint",
]


def _digest(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def commit_request_fingerprint(request: GitCommitRequest) -> str:
    """Fingerprint the exact caller commit intent."""
    return _digest(
        {
            "operation": "commit",
            "message_digest": message_digest(request.message),
            "amend": request.amend,
            "allow_empty": request.allow_empty,
        }
    )


def commit_assessment_fingerprint(observation: CommitObservation) -> str:
    """Fingerprint the approved staged state a commit is authorized against (R4)."""
    return _digest(
        {
            "operation": "commit",
            "branch": observation.branch,
            "head_before": observation.head_before,
            "parent_oids": list(observation.parent_oids),
            "staged_tree_oid": observation.staged_tree_oid,
            "message_digest": observation.message_digest,
            "amend": observation.amend,
        }
    )


def push_request_fingerprint(request: GitPushRequest) -> str:
    """Fingerprint the exact caller push intent."""
    return _digest(
        {
            "operation": "push",
            "remote": request.remote,
            "force": request.force,
            "force_with_lease": request.force_with_lease,
            "set_upstream": request.set_upstream,
            "updates": [
                {
                    "source_ref": u.source_ref,
                    "destination_ref": u.destination_ref,
                    "caller_expected_remote_oid": u.caller_expected_remote_oid,
                }
                for u in request.updates
            ],
        }
    )


def push_assessment_fingerprint(observation: PushObservation) -> str:
    """Fingerprint the trusted observed push state a push is authorized against."""
    update = observation.update
    return _digest(
        {
            "operation": "push",
            "remote": observation.remote,
            "remote_url": observation.remote_url,
            "destination_ref": update.destination_ref,
            "source_oid": update.source_oid,
            "approved_remote_oid": update.approved_remote_oid,
            "new_branch": update.new_branch,
            "non_fast_forward": update.non_fast_forward,
            "protected_branch": update.protected_branch,
            "force_intent": update.force_intent,
        }
    )
def stage_request_fingerprint(request: GitStageRequest) -> str:
    """Fingerprint caller-selected paths without trusting their file state."""
    return _digest({"operation": "stage", "paths": list(request.paths)})


def stage_assessment_fingerprint(observation: StageObservation) -> str:
    """Bind the live index and exact bytes/modes that may be staged."""
    return _digest({
        "operation": "stage", "branch": observation.branch,
        "index_sha256": observation.index_sha256,
        "files": [list(item) for item in observation.files],
    })
