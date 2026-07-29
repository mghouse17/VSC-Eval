"""Errors for the trusted content observers.

The observer layer prefers **findings over exceptions**: bounded scans that hit a
limit return partial safe findings with ``scan_truncated`` set, rather than raising.
Only genuine misconfiguration raises.
"""

from __future__ import annotations

__all__ = ["ObserverError", "ObserverConfigError"]


class ObserverError(ValueError):
    """Base class for trusted-observer failures."""

    code: str = "observer_error"


class ObserverConfigError(ObserverError):
    """The observer configuration/limits are invalid."""

    code = "observer_config"
