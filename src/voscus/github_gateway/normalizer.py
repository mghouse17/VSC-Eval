"""Observation → canonical Action + ConnectorObservation (D5).

The gateway is a trusted observer: it owns ``payload.requested`` (safe caller
intent — digests only, R2) and ``payload.observed`` (independently derived GitHub
signals). ``action_type`` is ``code_write``; graduated risk is driven by policy on
the observed signals so ordinary requests stay ALLOW/WARN.
"""

from __future__ import annotations

from voscus.engine.action_schema import (
    Action,
    ActionContext,
    ActionPermissions,
    ActionReversibility,
)
from voscus.engine.connector_observation import ConnectorObservation
from voscus.github_gateway.models import GitHubOperation
from voscus.github_gateway.observations import GitHubObservation

__all__ = ["build_action_and_observation"]

_CONNECTOR_SOURCE = "github"
_IRREVERSIBLE_OPS = {
    GitHubOperation.MERGE_PULL_REQUEST,
    GitHubOperation.DELETE_BRANCH,
    GitHubOperation.CREATE_RELEASE,
}
_CRITICAL_SIGNALS = (
    "protected_base", "protected_branch", "default_branch", "deployment_workflow",
    "public_release", "protected_tag",
)


def build_action_and_observation(
    observation: GitHubObservation, agent_id: str
) -> tuple[Action, ConnectorObservation]:
    """Build the canonical (Action, ConnectorObservation) for the engine."""
    is_reversible = observation.operation not in _IRREVERSIBLE_OPS
    critical = any(observation.signals.get(name) for name in _CRITICAL_SIGNALS)
    observed = dict(observation.signals)
    observation_kwargs = {
        "source": _CONNECTOR_SOURCE,
        "is_reversible": is_reversible,
        "environment": "local",
        "critical": True if critical else None,
    }
    if observation.observer is not None:
        observed.update(observation.observer.to_observed_payload())
        findings_kwargs = observation.observer.observation_kwargs()
        if findings_kwargs.get("critical") is True:
            observation_kwargs["critical"] = True
        observation_kwargs.update(
            {key: value for key, value in findings_kwargs.items() if key != "critical"}
        )
    payload = {
        "event_source": _CONNECTOR_SOURCE,
        "requested": {"operation": observation.operation.value, **observation.requested},
        "observed": observed,
    }
    action = Action(
        agent_id=agent_id,
        action_type="code_write",
        execution_scope="repository",
        target_system=_CONNECTOR_SOURCE,
        target_resource=f"{observation.repository}:{observation.resource}",
        context=ActionContext(
            goal=f"github {observation.operation.value}", plan=None, environment="local"
        ),
        permissions=ActionPermissions(roles=(), can_override=False, requires_approval=False),
        reversibility=ActionReversibility(
            is_reversible=is_reversible,
            difficulty="easy" if is_reversible else "hard",
            time_estimate=None,
        ),
        payload=payload,
    )
    connector_observation = ConnectorObservation(**observation_kwargs)
    return action, connector_observation
