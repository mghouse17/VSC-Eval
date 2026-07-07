"""GitHub connector: webhook event → canonical Action, observation, and evaluation."""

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
    GitHubEvaluationError,
    InvalidGitHubEventError,
    UnsupportedGitHubEventError,
)
from voscus.connectors.github.verification import VerifiedGitHubEvent
from voscus.engine.action_schema import Action, ActionValidationError
from voscus.engine.blast_radius import BlastRadiusError
from voscus.engine.connector_observation import (
    ConnectorObservation,
    ConnectorObservationError,
)
from voscus.engine.decision_engine import DecisionEngineError
from voscus.engine.explanation_engine import ExplanationError
from voscus.engine.orchestrator import EvaluationError, EvaluationResult, evaluate_action
from voscus.engine.policy_engine import PolicySet, PolicyValidationError
from voscus.engine.provenance import CONNECTOR_OBSERVED, UNVERIFIED_INPUT
from voscus.engine.risk_engine import RiskEngineError
from voscus.engine.risk_score import RiskScoreValidationError

_MAX_DELIVERY_ID_LENGTH = 256

# Known engine failure types. No shared engine base class exists; an explicit
# tuple keeps unexpected ValueErrors (programming errors) propagating unwrapped.
_ENGINE_ERRORS: tuple[type[Exception], ...] = (
    EvaluationError,
    DecisionEngineError,
    BlastRadiusError,
    RiskEngineError,
    PolicyValidationError,
    ConnectorObservationError,
    ExplanationError,
    RiskScoreValidationError,
    ActionValidationError,
)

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
    """GitHub webhook normalizer and in-process evaluator for Voscus Core.

    GitHubConnector performs in-process normalization and evaluation. It does
    not authenticate webhook signatures by itself — GitHubWebhookVerifier does,
    and only its VerifiedGitHubEvent output unlocks authoritative observations
    (evaluate_verified). evaluate_preview handles unverified events with the
    observation withheld.

    REVERSIBILITY SEMANTICS: action.reversibility.is_reversible=False means
    "not safely reversible in the absence of trusted enrichment" — not
    "physically impossible to reverse." Old commits may still exist; deleted
    refs may be recreatable.

    PROVENANCE: normalize_event establishes structure, not authenticated
    provenance — its output carries no facts_source. Provenance is assigned at
    evaluation time from the verification capability: evaluate_preview stamps
    "unverified_input"; evaluate_verified stamps "connector_observed".

    AUTHENTICATION: the token (VOSCUS_GITHUB_TOKEN) is stored for future API
    enrichment only. No network requests happen during normalization or
    evaluation, and the token never appears in repr, logs, or exceptions.

    A remote connector deployment may call the public API once connector/API
    separation is needed — not implemented here.
    """

    name = "github"

    def __init__(
        self,
        token: str | None = None,
        evaluator: Callable[..., EvaluationResult] | None = None,
    ) -> None:
        self._token = token
        # Injected for test determinism; defaults to the canonical engine entry
        # point. policy_set arrives per call, mirroring how routes use the
        # policy provider — no global engine state is constructed here.
        self._evaluator = evaluator if evaluator is not None else evaluate_action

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

    def evaluate_preview(
        self,
        event_type: str,
        payload: Mapping[str, Any],
        policy_set: PolicySet,
        *,
        delivery_id: str | None = None,
    ) -> EvaluationResult:
        """Advisory evaluation of an UNVERIFIED event.

        The connector observation is withheld (the engine receives
        observation=None) and the result is stamped
        facts_source="unverified_input": normalization creates structured
        CANDIDATE facts; authentication permits those facts to become
        authoritative observations. The normalized Action remains low-trust
        input and still affects structural safeguards (action-type escalation
        floors) and policy evaluation. Preview results must not be persisted
        as authenticated decisions.
        """
        action, _observation = self.normalize_event(
            event_type, payload, delivery_id=delivery_id
        )
        return self._run_engine(action, None, policy_set, UNVERIFIED_INPUT)

    def evaluate_verified(
        self,
        event: VerifiedGitHubEvent,
        policy_set: PolicySet,
    ) -> EvaluationResult:
        """Evaluate a signature-verified event with its authoritative observation.

        Accepts only VerifiedGitHubEvent — created exclusively by
        GitHubWebhookVerifier.verify() after X-Hub-Signature-256 verification.
        Consumes event.payload, parsed fresh from the verified raw bytes; the
        result is stamped facts_source="connector_observed".
        """
        # Exact type check: a subclass could bypass the constructor guard.
        if type(event) is not VerifiedGitHubEvent:  # pylint: disable=unidiomatic-typecheck
            raise InvalidGitHubEventError(
                "evaluate_verified requires a VerifiedGitHubEvent"
            )
        action, observation = self.normalize_event(
            event.event_type, event.payload, delivery_id=event.delivery_id
        )
        return self._run_engine(action, observation, policy_set, CONNECTOR_OBSERVED)

    def _run_engine(
        self,
        action: Action,
        observation: ConnectorObservation | None,
        policy_set: PolicySet,
        facts_source: str,
    ) -> EvaluationResult:
        """Invoke the evaluator and validate its result contract.

        Known engine failures are wrapped as GitHubEvaluationError (chained,
        sanitized); unexpected errors propagate unwrapped. The injected
        evaluator's result is validated for type and provenance so dependency
        injection cannot silently break the preview/authoritative contract.
        """
        try:
            result = self._evaluator(
                action=action,
                policy_set=policy_set,
                observation=observation,
                facts_source=facts_source,
            )
        except _ENGINE_ERRORS as exc:
            # Message carries no payload contents, token, or engine detail.
            raise GitHubEvaluationError("GitHub event evaluation failed") from exc
        if not isinstance(result, EvaluationResult):
            raise GitHubEvaluationError("GitHub evaluator returned an invalid result")
        if result.facts_source != facts_source:
            raise GitHubEvaluationError(
                "GitHub evaluator returned inconsistent provenance"
            )
        return result
