"""Canonical production determination for Voscus Core.

This module is the SINGLE authoritative implementation of "is this execution
production?". It is intentionally independent of application models, engine
modules, connector implementations, and the persistence layer: it operates only
on primitive string values, imports nothing from the rest of the codebase, and
has no side effects (no logging, policy evaluation, connector access, or database
operations). Dependency direction is strictly one-way — engine, connectors, and
future ingress paths depend on this module, never the reverse.

Extensibility invariant:
    Risk scoring, decision floors, connectors, future webhook ingress, deployment
    metadata, and future execution sources must obtain production classification
    exclusively through this resolver. New production signals are incorporated
    only by extending production_signals(). Independent production-detection logic
    elsewhere in the repository is prohibited.

Classification is a monotonic, fail-safe OR across all production signals:
additional evidence may only preserve or increase confidence that an execution is
production. No lower-risk signal may suppress a production-positive signal from
another source (an observed environment of "local" never erases a claimed
environment of "production", and vice versa).

Normalization (whitespace-trim + case-fold) is applied only for comparison here;
callers pass their raw stored values, which remain unchanged in serialized and
persisted evidence so original provenance is reconstructable.
"""

from __future__ import annotations

from dataclasses import dataclass

# The set of environment names that indicate production. This is the only place
# production environment names are defined; extend it here, never inline.
_PRODUCTION_ENVIRONMENTS: frozenset[str] = frozenset({"production", "prod"})

# The execution_scope value that indicates production.
_PRODUCTION_EXECUTION_SCOPE: str = "production"


def normalize_environment(value: str | None) -> str | None:
    """Return a comparison-normalized environment string, or None.

    None-safe: None in, None out. Normalization is whitespace-trim + lowercase.
    The result is for comparison only — callers keep their raw value for evidence.
    """
    if value is None:
        return None
    return value.strip().lower()


def normalize_execution_scope(value: str | None) -> str | None:
    """Return a comparison-normalized execution_scope string, or None.

    None-safe: None in, None out. Normalization is whitespace-trim + lowercase.
    """
    if value is None:
        return None
    return value.strip().lower()


@dataclass(frozen=True)
class ProductionSignals:
    """Which individual sources independently indicate production.

    is_production is the monotonic OR across the three signals. sources lists the
    fired sources (in fixed order) for future explainability without an API change.
    """

    execution_scope: bool
    observed_environment: bool
    claimed_environment: bool

    @property
    def is_production(self) -> bool:
        """True if any single source indicates production (monotonic OR)."""
        return (
            self.execution_scope
            or self.observed_environment
            or self.claimed_environment
        )

    @property
    def sources(self) -> tuple[str, ...]:
        """The names of the sources that fired, in a stable order."""
        fired: list[str] = []
        if self.execution_scope:
            fired.append("execution_scope")
        if self.observed_environment:
            fired.append("observed_environment")
        if self.claimed_environment:
            fired.append("claimed_environment")
        return tuple(fired)


def production_signals(
    *,
    execution_scope: str | None,
    observed_environment: str | None,
    claimed_environment: str | None,
) -> ProductionSignals:
    """Classify each production source independently from primitive values.

    - execution_scope fires when it normalizes to "production".
    - observed_environment / claimed_environment fire when they normalize to a
      value in the production-environment set ({"production", "prod"}).

    A missing signal (None) simply does not fire; it never suppresses another.
    """
    return ProductionSignals(
        execution_scope=normalize_execution_scope(execution_scope)
        == _PRODUCTION_EXECUTION_SCOPE,
        observed_environment=normalize_environment(observed_environment)
        in _PRODUCTION_ENVIRONMENTS,
        claimed_environment=normalize_environment(claimed_environment)
        in _PRODUCTION_ENVIRONMENTS,
    )
