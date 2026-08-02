"""Policy digest for the guarded git capability.

A stable digest over the loaded git policy (stronger than the version string),
bound into every capability so a policy swap invalidates outstanding capabilities.
Mirrors ``voscus.guarded_files.policy``.
"""

from voscus.policy_binding import policy_digest

__all__ = ["policy_digest"]
