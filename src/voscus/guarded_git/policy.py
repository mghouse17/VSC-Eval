"""Policy digest for the guarded git capability.

A stable digest over the loaded git policy (stronger than the version string),
bound into every capability so a policy swap invalidates outstanding capabilities.
Mirrors ``voscus.guarded_files.service._policy_digest``.
"""

from __future__ import annotations

import hashlib

from voscus.engine.policy_engine import PolicySet

__all__ = ["policy_digest"]


def policy_digest(policy_set: PolicySet) -> str:
    """Stable SHA-256 digest of the loaded git policy."""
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
