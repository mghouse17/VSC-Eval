"""Voscus trusted content observers (Phase 1 extension).

A narrow, high-signal layer that inspects the **actual proposed content** (staged Git
diff, file bytes being written, parsed shell command) **before execution** and derives
trusted risk facts (secret detection, sensitive paths, diff magnitude, force-push /
history-rewrite) into a single authoritative ``TrustedObserverFindings``. The
connectors project it once into the existing ``ConnectorObservation`` +
``payload.observed`` (``facts_source=connector_observed``); the existing policy engine
decides. Secret values are never persisted, logged, or returned.
"""

from __future__ import annotations

from voscus.observers.errors import ObserverConfigError, ObserverError
from voscus.observers.models import (
    ACTIVE_ANALYZERS,
    OBSERVER_VERSION,
    SCAN_STOP_REASONS,
    ObserverLimits,
    SecretScanResult,
    SourceKind,
    TrustedObserverFindings,
)
from voscus.observers.service import TrustedObserverService

__all__ = [
    "TrustedObserverService",
    "TrustedObserverFindings",
    "ObserverLimits",
    "SecretScanResult",
    "SourceKind",
    "OBSERVER_VERSION",
    "ACTIVE_ANALYZERS",
    "SCAN_STOP_REASONS",
    "ObserverError",
    "ObserverConfigError",
]
