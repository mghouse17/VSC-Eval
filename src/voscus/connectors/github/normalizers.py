"""Event-specific normalizers for the GitHub connector.

Each normalizer converts one GitHub webhook event family into a canonical
(Action, ConnectorObservation) pair. Normalizers are pure and deterministic:
same payload + same delivery_id → identical output. They never mutate the
caller's payload and make no network requests.

Trust rules:
- Risk-relevant facts (observed changed files) go into ConnectorObservation.
- action.payload preserves event metadata for API visibility only — engines
  never read risk-relevant values from it.
- No production inference: execution_scope is always "repository" and
  context.environment is always "unknown"; a webhook cannot prove deployment tier.
  The connector emits no production signal — production classification is left
  entirely to the canonical resolver (voscus.domain.environment) at evaluation time.
- roles=() — a webhook proves sender identity, not repository role.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any, Mapping

from voscus.connectors.github.types import (
    _PR_CODE_WRITE_ACTIONS,
    InvalidGitHubEventError,
    MissingGitHubFieldError,
    UnsupportedGitHubEventError,
)
from voscus.engine.action_schema import (
    Action,
    ActionContext,
    ActionPermissions,
    ActionReversibility,
)
from voscus.engine.connector_observation import ConnectorObservation

_GITHUB_NAMESPACE = uuid.NAMESPACE_URL


def _canonical_event_hash(fields: dict[str, Any]) -> str:
    """Return a SHA-256 hex digest of the canonical JSON form of identity fields."""
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _derive_action_id(delivery_id: str | None, identity_fields: dict[str, Any]) -> uuid.UUID:
    """Derive a deterministic Action id for a GitHub event.

    delivery_id (the X-GitHub-Delivery header) is the preferred identity source:
    GitHub guarantees it unique per delivery, so webhook retries reuse the same id.

    The canonical-hash fallback is a BEST-EFFORT DEDUPLICATION KEY, not guaranteed
    unique event identity — rapid repeated lifecycles of the same ref (delete,
    recreate, delete) can collide. Its use is limited to tests and offline
    normalization; production webhook ingestion must supply delivery_id.

    The "github:" prefix prevents collisions with other connectors deriving ids
    in the same UUID namespace.
    """
    if delivery_id:
        key = f"github:delivery:{delivery_id}"
    else:
        key = f"github:event:{_canonical_event_hash(identity_fields)}"
    return uuid.uuid5(_GITHUB_NAMESPACE, key)


def _require_field(payload: Mapping[str, Any], *path: str, event_type: str) -> Any:
    """Walk nested mapping keys; raise MissingGitHubFieldError naming the dotted path.

    Error messages identify the missing field name only — never the payload contents.
    """
    current: Any = payload
    for i, key in enumerate(path):
        if not isinstance(current, Mapping) or key not in current or current[key] is None:
            dotted = ".".join(path[: i + 1])
            raise MissingGitHubFieldError(
                f"Missing required GitHub field: {dotted} (event: {event_type})"
            )
        current = current[key]
    return current


def _parse_github_timestamp(raw: Any) -> datetime | None:
    """Parse a GitHub-provided timestamp.

    Missing/None → None. Valid ISO 8601 → timezone-aware UTC datetime.
    Present but malformed → InvalidGitHubEventError: silently converting bad
    connector data into "unknown" would weaken provenance.
    """
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise InvalidGitHubEventError(
            f"GitHub timestamp must be an ISO 8601 string, got {type(raw).__name__!r}"
        )
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise InvalidGitHubEventError(
            "GitHub timestamp is not a valid ISO 8601 datetime"
        ) from exc
    if parsed.tzinfo is None:
        raise InvalidGitHubEventError(
            "GitHub timestamp must be timezone-aware"
        )
    return parsed.astimezone(UTC)


def _extract_changed_files(
    commits: list[Any],
) -> tuple[list[str], list[str], list[str], list[str]]:
    """Extract (added, modified, removed, all_changed) from push commits.

    Each list is sorted and deduplicated for deterministic output. Non-mapping
    commits and non-string paths are skipped rather than raised — GitHub controls
    this data, but partial robustness keeps normalization total for odd payloads.
    """
    added: set[str] = set()
    modified: set[str] = set()
    removed: set[str] = set()
    for commit in commits:
        if not isinstance(commit, Mapping):
            continue
        for key, bucket in (("added", added), ("modified", modified), ("removed", removed)):
            entries = commit.get(key) or []
            if isinstance(entries, list):
                bucket.update(p for p in entries if isinstance(p, str) and p.strip())
    all_changed = added | modified | removed
    return sorted(added), sorted(modified), sorted(removed), sorted(all_changed)


def _repository_fields(
    payload: Mapping[str, Any], *, event_type: str
) -> tuple[str, int, str]:
    """Return (full_name, repo_id, sender_login) — required by every event."""
    full_name = _require_field(payload, "repository", "full_name", event_type=event_type)
    repo_id = _require_field(payload, "repository", "id", event_type=event_type)
    sender_login = _require_field(payload, "sender", "login", event_type=event_type)
    return full_name, repo_id, sender_login


# Linear field extraction: each local names one payload fact before assembly.
def normalize_push_event(  # pylint: disable=too-many-locals
    payload: Mapping[str, Any], delivery_id: str | None = None
) -> tuple[Action, ConnectorObservation]:
    """Normalize a GitHub push webhook event."""
    event_type = "push"
    full_name, repo_id, sender_login = _repository_fields(payload, event_type=event_type)
    default_branch = _require_field(
        payload, "repository", "default_branch", event_type=event_type
    )
    ref = _require_field(payload, "ref", event_type=event_type)
    before = _require_field(payload, "before", event_type=event_type)
    after = _require_field(payload, "after", event_type=event_type)

    forced = bool(payload.get("forced", False))
    commits = payload.get("commits") or []
    if not isinstance(commits, list):
        raise InvalidGitHubEventError("GitHub push field 'commits' must be a list")

    branch_name = ref.removeprefix("refs/heads/") if isinstance(ref, str) else ref
    added, modified, removed, all_changed = _extract_changed_files(commits)

    head_commit = payload.get("head_commit")
    head_commit_ts = head_commit.get("timestamp") if isinstance(head_commit, Mapping) else None
    observed_at = _parse_github_timestamp(head_commit_ts)

    identity_fields = {
        "repo_id": repo_id,
        "event_type": event_type,
        "ref": ref,
        "before": before,
        "after": after,
    }

    action = Action(
        id=_derive_action_id(delivery_id, identity_fields),
        agent_id=sender_login,
        # A force push rewrites history — a data mutation, not a plain code write.
        action_type="data_mutate" if forced else "code_write",
        execution_scope="repository",
        target_system="github",
        target_resource=f"repo:{full_name}",
        context=ActionContext(
            goal=f"Push to {branch_name} in {full_name}",
            plan=None,
            environment="unknown",
        ),
        permissions=ActionPermissions(roles=(), can_override=False, requires_approval=False),
        reversibility=ActionReversibility(
            # Conservative: "not safely reversible without trusted enrichment",
            # not "physically impossible to reverse".
            is_reversible=False,
            difficulty="hard" if forced else "medium",
            time_estimate=None,
        ),
        payload={
            "event_source": "github",
            "repository": full_name,
            "event_type": event_type,
            "ref": ref,
            "branch": branch_name,
            "is_default_branch": branch_name == default_branch,
            "before_sha": before,
            "after_sha": after,
            "forced": forced,
            "commit_count": len(commits),
            "added_files": added,
            "modified_files": modified,
            "removed_files": removed,
            "files_changed": all_changed,
        },
    )

    observation = ConnectorObservation(
        source="github",
        observed_at=observed_at,
        is_reversible=None,  # a webhook cannot prove recoverability either way
        environment=None,
        services=None,
        files_changed=tuple(all_changed) if all_changed else None,
        # target_files is reserved for connectors that can verify INTENT;
        # a push webhook only reports observed changes.
        target_files=None,
        files_changed_complete=False,  # GitHub truncates commit file lists on large pushes
    )
    return action, observation


# Linear field extraction: each local names one payload fact before assembly.
def normalize_pull_request_event(  # pylint: disable=too-many-locals
    payload: Mapping[str, Any], delivery_id: str | None = None
) -> tuple[Action, ConnectorObservation]:
    """Normalize a GitHub pull_request webhook event."""
    event_type = "pull_request"
    full_name, repo_id, sender_login = _repository_fields(payload, event_type=event_type)
    default_branch = _require_field(
        payload, "repository", "default_branch", event_type=event_type
    )
    event_action = _require_field(payload, "action", event_type=event_type)
    pr_number = _require_field(payload, "pull_request", "number", event_type=event_type)
    base_ref = _require_field(payload, "pull_request", "base", "ref", event_type=event_type)
    head_ref = _require_field(payload, "pull_request", "head", "ref", event_type=event_type)
    head_sha = _require_field(payload, "pull_request", "head", "sha", event_type=event_type)
    pr_author = _require_field(payload, "pull_request", "user", "login", event_type=event_type)
    updated_at = _require_field(payload, "pull_request", "updated_at", event_type=event_type)

    pr = payload["pull_request"]
    pr_merged = bool(pr.get("merged", False))
    pr_draft = bool(pr.get("draft", False))

    if event_action in _PR_CODE_WRITE_ACTIONS:
        action_type = "code_write"
    elif event_action == "closed" and pr_merged:
        action_type = "data_mutate"
    elif event_action == "closed":
        # Closing without merging writes no code — it is a governance decision.
        action_type = "governance_decision"
    else:
        raise UnsupportedGitHubEventError(
            f"Unsupported pull_request action: {event_action!r}. "
            f"Supported: {sorted(_PR_CODE_WRITE_ACTIONS | {'closed'})}"
        )

    identity_fields = {
        "repo_id": repo_id,
        "event_type": event_type,
        "event_action": event_action,
        "pr_number": pr_number,
        "head_sha": head_sha,
        "updated_at": updated_at,
    }

    action = Action(
        id=_derive_action_id(delivery_id, identity_fields),
        agent_id=sender_login,
        action_type=action_type,
        execution_scope="repository",
        target_system="github",
        target_resource=f"repo:{full_name}",
        context=ActionContext(
            goal=f"Pull request #{pr_number} {event_action} in {full_name}",
            plan=None,
            environment="unknown",
        ),
        permissions=ActionPermissions(roles=(), can_override=False, requires_approval=False),
        reversibility=ActionReversibility(
            is_reversible=False,
            difficulty="medium",
            time_estimate=None,
        ),
        payload={
            "event_source": "github",
            "repository": full_name,
            "event_type": event_type,
            "event_action": event_action,
            "pr_number": pr_number,
            "base_branch": base_ref,
            "head_branch": head_ref,
            "is_default_base": base_ref == default_branch,
            "merged": pr_merged,
            "draft": pr_draft,
            "author": pr_author,
        },
    )

    observation = ConnectorObservation(
        source="github",
        is_reversible=None,
        environment=None,
        services=None,
        # pull_request webhooks carry no file lists; enrichment via the
        # authenticated PR files API is a future task.
        files_changed=None,
        target_files=None,
        files_changed_complete=None,
    )
    return action, observation


def _normalize_ref_event(
    payload: Mapping[str, Any],
    delivery_id: str | None,
    *,
    event_type: str,
    action_type: str,
    difficulty: str,
) -> tuple[Action, ConnectorObservation]:
    """Shared normalizer for create/delete branch/tag events."""
    full_name, repo_id, sender_login = _repository_fields(payload, event_type=event_type)
    ref = _require_field(payload, "ref", event_type=event_type)
    ref_type = _require_field(payload, "ref_type", event_type=event_type)

    identity_fields = {
        "repo_id": repo_id,
        "event_type": event_type,
        "ref_type": ref_type,
        "ref": ref,
        "sender_login": sender_login,
    }

    action = Action(
        id=_derive_action_id(delivery_id, identity_fields),
        agent_id=sender_login,
        action_type=action_type,
        execution_scope="repository",
        target_system="github",
        target_resource=f"repo:{full_name}",
        context=ActionContext(
            goal=f"{event_type.capitalize()} {ref_type} {ref} in {full_name}",
            plan=None,
            environment="unknown",
        ),
        permissions=ActionPermissions(roles=(), can_override=False, requires_approval=False),
        reversibility=ActionReversibility(
            is_reversible=False,
            difficulty=difficulty,
            time_estimate=None,
        ),
        payload={
            "event_source": "github",
            "repository": full_name,
            "event_type": event_type,
            "ref": ref,
            "ref_type": ref_type,
        },
    )

    observation = ConnectorObservation(
        source="github",
        is_reversible=None,
        environment=None,
        services=None,
        files_changed=None,
        target_files=None,
        files_changed_complete=None,
    )
    return action, observation


def normalize_create_event(
    payload: Mapping[str, Any], delivery_id: str | None = None
) -> tuple[Action, ConnectorObservation]:
    """Normalize a GitHub create (branch/tag) webhook event.

    config_change, not data_mutate: branch/tag creation is routine development
    activity and must not inherit the data_mutate engine escalation floor.
    """
    return _normalize_ref_event(
        payload,
        delivery_id,
        event_type="create",
        action_type="config_change",
        difficulty="medium",
    )


def normalize_delete_event(
    payload: Mapping[str, Any], delivery_id: str | None = None
) -> tuple[Action, ConnectorObservation]:
    """Normalize a GitHub delete (branch/tag) webhook event.

    difficulty="hard" is conservative: the ref is gone, but git reflog or a
    recreate may still recover it, so observation.is_reversible stays None.
    """
    return _normalize_ref_event(
        payload,
        delivery_id,
        event_type="delete",
        action_type="data_mutate",
        difficulty="hard",
    )
