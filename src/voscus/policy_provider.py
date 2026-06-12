"""Versioned in-memory policy provider."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock, RLock
from time import perf_counter

from voscus.engine.policy_engine import PolicySet, load_policy_file


@dataclass(frozen=True, kw_only=True)
class PolicySnapshot:
    """Consistent snapshot of the active policy and provider metadata."""

    policy_set: PolicySet
    version: int
    last_loaded_at: datetime
    last_load_duration_ms: float


@dataclass(init=False)
class PolicyProvider:
    """Hold the active policy set and replace it atomically after successful reloads."""

    def __init__(
        self,
        *,
        path: str | Path,
        policy_set: PolicySet,
        version: int = 1,
        last_load_duration_ms: float = 0.0,
    ) -> None:
        self.path = path
        self._policy_set = policy_set
        self._version = version
        self._last_loaded_at = datetime.now(UTC)
        self._last_load_duration_ms = last_load_duration_ms
        self._lock = RLock()
        self._reload_lock = Lock()  # serialises concurrent reloads; not reentrant by design

    @classmethod
    def from_file(cls, path: str | Path) -> PolicyProvider:
        started = perf_counter()
        policy_set = load_policy_file(path)
        duration_ms = (perf_counter() - started) * 1000.0
        return cls(
            path=path,
            policy_set=policy_set,
            last_load_duration_ms=duration_ms,
        )

    def get(self) -> PolicySet:
        return self.snapshot().policy_set

    def snapshot(self) -> PolicySnapshot:
        with self._lock:
            return PolicySnapshot(
                policy_set=self._policy_set,
                version=self._version,
                last_loaded_at=self._last_loaded_at,
                last_load_duration_ms=self._last_load_duration_ms,
            )

    def reload(self) -> PolicySet:
        with self._reload_lock:
            started = perf_counter()
            policy_set = load_policy_file(self.path)  # parse outside read lock; inside reload lock
            duration_ms = (perf_counter() - started) * 1000.0
            loaded_at = datetime.now(UTC)
            with self._lock:
                self._policy_set = policy_set
                self._version += 1
                self._last_loaded_at = loaded_at
                self._last_load_duration_ms = duration_ms
            return policy_set
