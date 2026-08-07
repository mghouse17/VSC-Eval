"""Build a :class:`RetryPolicy` from deployment configuration.

This lives outside ``voscus.retry_safe`` on purpose. That package must not import
``voscus.config``: importing it executes the ``Config`` class body, which reads
secrets from the environment and, for file-backed values, from disk. When the
retry loop resolved its own bounds it did exactly that *inside* the retried
function, so a cold first import performed credential materialization on a retry
attempt. Reading the numbers here, once, at composition time, removes that edge
entirely.

``AgentRuntime`` does not import this module either — it takes an explicit
policy, so no implicit default can silently diverge from a tuned deployment.
"""

from __future__ import annotations

from voscus.config import Config
from voscus.retry_safe.models import RetryPolicy

__all__ = ["retry_policy_from_config"]


def retry_policy_from_config(config: type[Config] = Config) -> RetryPolicy:
    """Resolve the bounded busy-retry budget from configuration."""
    return RetryPolicy(
        max_retries=int(getattr(config, "VOSCUS_SQLITE_BUSY_MAX_RETRIES", 5)),
        base_delay_ms=int(getattr(config, "VOSCUS_SQLITE_BUSY_RETRY_BASE_MS", 25)),
    )
