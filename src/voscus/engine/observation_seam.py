"""Connector observation derivation seam for the /decisions HTTP route.

Phase 0: derive_connector_observation() always returns None — no connectors are wired.
Phase 1: add per-connector branches (github, cloud, banking) based on action.target_system
without changing the route handler.
"""

from __future__ import annotations

from voscus.engine.action_schema import Action
from voscus.engine.connector_observation import ConnectorObservation


def derive_connector_observation(action: Action) -> ConnectorObservation | None:
    """Return a ConnectorObservation for the action, or None if no connector is wired.

    Phase 0 always returns None. Future phases route on action.target_system
    to the appropriate connector (GitHub, cloud, banking, CI).
    """
    return None
