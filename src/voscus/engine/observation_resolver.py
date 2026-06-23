"""Centralized fact resolution: observation beats action structural fields.

Phase 0: resolves from ConnectorObservation or validated action structural fields.
Phase 1 note: may be renamed to fact_resolution.py as resolution sources expand
to include policies, external system state, and multi-connector attestation.
"""

from __future__ import annotations

import logging

from voscus.engine.action_schema import Action, normalize_environment
from voscus.engine.connector_observation import ConnectorObservation
from voscus.engine.types import ExecutionScope

_log = logging.getLogger(__name__)


def resolve_environment(
    action: Action,
    observation: ConnectorObservation | None,
) -> str:
    """Return canonical environment string. Always returns a value in ALLOWED_ENVIRONMENTS.

    Trust priority:
      1. observation.environment — connector-authoritative; normalized via normalize_environment()
      2. execution_scope == "production" — structural field (validated at schema level)
      3. action.context.environment — already canonical post-schema normalization

    payload["environment"] is never read.
    """
    if observation is not None and observation.environment is not None:
        env = normalize_environment(observation.environment)
        if env == "unknown":
            _log.info(
                "Connector supplied unrecognised environment %r; treating as unknown",
                observation.environment,
                extra={"source": observation.source, "action_id": str(action.id)},
            )
        return env
    if action.execution_scope == ExecutionScope.PRODUCTION.value:
        return "production"
    return action.context.environment


def resolve_reversibility(
    action: Action,
    observation: ConnectorObservation | None,
) -> bool:
    """Return is_reversible, observation-first.

    Trust priority:
      1. observation.is_reversible — connector-authoritative when not None
      2. action.reversibility.is_reversible — schema structural field

    payload["is_reversible"] is never read.
    """
    if observation is not None and observation.is_reversible is not None:
        return observation.is_reversible
    return action.reversibility.is_reversible
