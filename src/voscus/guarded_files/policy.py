"""Policy digest for the guarded filesystem capability.

A stable digest over the loaded filesystem policy (stronger than the version
string), bound into every capability so a policy swap invalidates outstanding
capabilities. Mirrors ``voscus.guarded_git.policy`` and
``voscus.github_gateway.policy``.

It lives here rather than on the facade because the runtime connector adapter
needs it and the facade now delegates TO the runtime: leaving it in
``service.py`` made ``agent_runtime`` and ``guarded_files.service`` import each
other.
"""

from voscus.policy_binding import policy_digest

__all__ = ["policy_digest"]
