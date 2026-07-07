"""Canonical facts-source (provenance) vocabulary for Voscus Core.

facts_source records HOW the risk-relevant facts behind an evaluation were
obtained. It is a property of ingestion, not of engine math:

- unverified_input: the action came from agent self-report or any other
  unauthenticated source; no trusted connector observation informed the result.
- connector_observed: an authenticated ingestion layer (e.g. a verified webhook)
  supplied a trusted ConnectorObservation that informed the result.

Both the evaluation orchestrator and the persistence layer validate against this
single vocabulary — one source of truth, two enforcement boundaries.
"""

from __future__ import annotations

UNVERIFIED_INPUT = "unverified_input"
CONNECTOR_OBSERVED = "connector_observed"

VALID_FACTS_SOURCES: frozenset[str] = frozenset({UNVERIFIED_INPUT, CONNECTOR_OBSERVED})
