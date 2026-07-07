"""Connector layer for Voscus Core.

Connectors translate external system events into canonical Action objects and
connector-derived ConnectorObservation facts. They contain no policy or decision
logic and make no network requests during normalization.
"""

from voscus.connectors.base import Connector
from voscus.connectors.github import GitHubConnector

__all__ = ["Connector", "GitHubConnector"]
