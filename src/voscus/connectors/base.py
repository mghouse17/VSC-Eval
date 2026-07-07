"""Connector protocol for Voscus Core.

A connector converts one external system's events into the canonical Voscus
Action model plus a ConnectorObservation of independently derived facts.
Future connectors (cloud, banking, CI/CD) implement the same protocol.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Mapping, Protocol

if TYPE_CHECKING:
    from voscus.engine.action_schema import Action
    from voscus.engine.connector_observation import ConnectorObservation


class Connector(Protocol):
    """Protocol every Voscus connector implements."""

    name: str

    def normalize_event(
        self,
        event_type: str,
        payload: Mapping[str, Any],
        delivery_id: str | None = None,
    ) -> tuple["Action", "ConnectorObservation"]:
        """Normalize one external event into (Action, ConnectorObservation).

        delivery_id is the external system's unique delivery identifier
        (e.g. GitHub's X-GitHub-Delivery header) used for stable action identity.
        """
        ...  # pylint: disable=unnecessary-ellipsis
