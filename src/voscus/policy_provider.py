"""Versioned in-memory policy provider."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from voscus.engine.policy_engine import PolicySet, load_policy_file


@dataclass
class PolicyProvider:
    """Hold the active policy set and replace it atomically after successful reloads."""

    path: str | Path
    _policy_set: PolicySet
    version: int = 1

    @classmethod
    def from_file(cls, path: str | Path) -> PolicyProvider:
        return cls(path=path, _policy_set=load_policy_file(path))

    def get(self) -> PolicySet:
        return self._policy_set

    def reload(self) -> PolicySet:
        policy_set = load_policy_file(self.path)
        self._policy_set = policy_set
        self.version += 1
        return policy_set
