"""Explicit authorization scopes passed across service/repository boundaries.

Raw identifiers are intentionally wrapped before they reach scoped repository
methods.  This makes the two read authorities different Python types rather
than a convention built around an optional ``agent_id``:

* :class:`AgentProjectScope` always carries both the durable Project identity
  and the authenticated agent identity.
* :class:`OperatorProjectScope` always carries the selected Project and the
  authenticated deployment operator.

The types carry no credentials and grant no authority on their own.  They are
constructed only after authentication and Project-key resolution by the
application services; repositories consume them so a call site must state which
scope it is using.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = [
    "AgentProjectScope",
    "OperatorContext",
    "OperatorProjectScope",
    "ProjectScope",
]


def _identifier(value: str, *, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()


@dataclass(frozen=True, slots=True)
class ProjectScope:
    """A durable Project boundary for Project-scoped repositories."""

    project_id: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "project_id", _identifier(self.project_id, name="project_id")
        )


@dataclass(frozen=True, slots=True)
class AgentProjectScope(ProjectScope):
    """The two mandatory predicates for an agent-owned repository read."""

    agent_id: str

    def __post_init__(self) -> None:
        ProjectScope.__post_init__(self)
        object.__setattr__(self, "agent_id", _identifier(self.agent_id, name="agent_id"))


@dataclass(frozen=True, slots=True)
class OperatorContext:
    """An authenticated deployment operator, before selecting a resource."""

    operator_id: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "operator_id", _identifier(self.operator_id, name="operator_id")
        )

    def project(self, project_id: str) -> "OperatorProjectScope":
        return OperatorProjectScope(
            project_id=project_id, operator_id=self.operator_id,
        )


@dataclass(frozen=True, slots=True)
class OperatorProjectScope(ProjectScope):
    """A Project selected by an authenticated deployment operator."""

    operator_id: str

    def __post_init__(self) -> None:
        ProjectScope.__post_init__(self)
        object.__setattr__(
            self, "operator_id", _identifier(self.operator_id, name="operator_id")
        )
