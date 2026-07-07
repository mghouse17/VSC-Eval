"""GitHub connector: webhook event → canonical (Action, ConnectorObservation)."""

from __future__ import annotations

import os
from typing import Any, Callable, Mapping

from voscus.connectors.github.normalizers import (
    normalize_create_event,
    normalize_delete_event,
    normalize_pull_request_event,
    normalize_push_event,
)
from voscus.connectors.github.types import (
    SUPPORTED_EVENT_TYPES,
    InvalidGitHubEventError,
    UnsupportedGitHubEventError,
)
from voscus.engine.action_schema import Action
from voscus.engine.connector_observation import ConnectorObservation

_MAX_DELIVERY_ID_LENGTH = 256

_NORMALIZERS: dict[
    str,
    Callable[[Mapping[str, Any], str | None], tuple[Action, ConnectorObservation]],
] = {
    "push": normalize_push_event,
    "pull_request": normalize_pull_request_event,
    "create": normalize_create_event,
    "delete": normalize_delete_event,
}


class GitHubConnector:
    """GitHub webhook normalizer for Voscus Core.

    REVERSIBILITY SEMANTICS: action.reversibility.is_reversible=False means
    "not safely reversible in the absence of trusted enrichment" — not
    "physically impossible to reverse." Old commits may still exist; deleted
    refs may be recreatable.

    PROVENANCE: normalize_event establishes structure, not authenticated
    provenance. Do NOT assign facts_source based on this output. Webhook
    signature verification (X-Hub-Signature-256) and provenance stamping belong
    in the authenticated webhook route layer (deferred to a future task).

    AUTHENTICATION: the token (VOSCUS_GITHUB_TOKEN) is stored for future API
    enrichment only. No network requests happen during normalization, and the
    token never appears in repr, logs, or exceptions.
    """

    name = "github"

    def __init__(self, token: str | None = None) -> None:
        self._token = token

    def __repr__(self) -> str:
        return f"GitHubConnector(token={'set' if self._token else 'not set'})"

    @classmethod
    def from_env(cls) -> "GitHubConnector":
        """Build a connector using the VOSCUS_GITHUB_TOKEN environment variable."""
        return cls(token=os.getenv("VOSCUS_GITHUB_TOKEN"))

    def normalize_event(
        self,
        event_type: str,
        payload: Mapping[str, Any],
        delivery_id: str | None = None,
    ) -> tuple[Action, ConnectorObservation]:
        """Normalize a GitHub webhook event into (Action, ConnectorObservation).

        event_type is compared case-sensitively against GitHub's lowercase event
        names — "Push" is rejected the same as any unsupported value.

        delivery_id should carry the X-GitHub-Delivery header. Production webhook
        ingestion must supply it; without it, action identity falls back to a
        best-effort canonical event hash that can collide on rapid repeated
        ref lifecycles.
        """
        if not isinstance(payload, Mapping):
            raise InvalidGitHubEventError("payload must be a mapping")
        if delivery_id is not None:
            if not isinstance(delivery_id, str):
                raise InvalidGitHubEventError("delivery_id must be a non-empty string")
            delivery_id = delivery_id.strip()  # " x " and "x" must derive the same Action.id
            if not delivery_id:
                raise InvalidGitHubEventError("delivery_id must be a non-empty string")
            if len(delivery_id) > _MAX_DELIVERY_ID_LENGTH:
                raise InvalidGitHubEventError(
                    f"delivery_id must be <= {_MAX_DELIVERY_ID_LENGTH} characters"
                )
        if event_type not in SUPPORTED_EVENT_TYPES:
            raise UnsupportedGitHubEventError(
                f"Unsupported GitHub event type: {event_type!r}. "
                f"Supported: {sorted(SUPPORTED_EVENT_TYPES)}"
            )
        return _NORMALIZERS[event_type](payload, delivery_id)
