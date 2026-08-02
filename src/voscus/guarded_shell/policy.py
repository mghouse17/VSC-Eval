"""Policy digest for the guarded shell capability.

A stable digest over the loaded shell policy (stronger than the version string),
bound into every capability so a policy swap invalidates outstanding
capabilities. Mirrors ``voscus.guarded_files.policy``, which explains why the
digest lives beside the connector rather than on the facade.
"""

from voscus.policy_binding import policy_digest

__all__ = ["policy_digest"]
