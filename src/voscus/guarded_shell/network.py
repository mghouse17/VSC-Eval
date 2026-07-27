"""Declared-network assessment (S7).

Network intent is a trusted policy input; it is NOT independently observed this
phase (``observed="unknown"``). A future phase may add real egress observation.
"""

from __future__ import annotations

from voscus.guarded_shell.models import NetworkAssessment, NetworkDeclaration

__all__ = ["assess_network"]


def assess_network(declaration: NetworkDeclaration) -> NetworkAssessment:
    """Convert a declared network intent into an assessment (observed=unknown)."""
    return NetworkAssessment(
        required=declaration.required,
        hosts=declaration.hosts,
        ports=declaration.ports,
        protocols=declaration.protocols,
        observed="unknown",
    )
