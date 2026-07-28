"""Policy digest for the GitHub gateway (bound into every capability)."""

from __future__ import annotations

import hashlib

from voscus.engine.policy_engine import PolicySet

__all__ = ["policy_digest"]


def policy_digest(policy_set: PolicySet) -> str:
    """Stable SHA-256 digest of the loaded GitHub policy."""
    material = "|".join(
        [
            policy_set.name,
            policy_set.policy_version,
            *(r.id for r in policy_set.hard_blocks),
            *(r.id for r in policy_set.require_approval),
            *(r.id for r in policy_set.warn),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()
