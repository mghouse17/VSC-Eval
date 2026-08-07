"""The retry-safe boundary: database-only work that may be safely re-run.

Retrying a contended SQLite write is only sound if the retried work is short,
database-only and idempotent. The previous design stated that as a docstring
constraint over an arbitrary ``Callable[[], T]``; this package makes it
structural instead:

* the only way to get retry is to be one of the named operations exported here;
* inputs are inert, runtime-validated value objects — no connector, executor,
  capability or callable crosses the boundary;
* the retry loop owns the transaction, so a confirmed commit cannot be replayed;
* nothing in the package reads configuration, so no attempt can trigger secret
  materialization.

``scripts/retry_call_graph.py`` enforces the rest transitively: every call
reachable from a retry operation must stay inside a small allowlist of
database-only modules, with no external sink, no function-local import, and no
unresolved dynamic dispatch.

``__all__`` is deliberately **callable-only**, so no value type can be mistaken
for a retry root. The supporting types have explicit import paths:
``voscus.retry_safe.models`` for :class:`RetryPolicy` and the request/result
objects, ``voscus.retry_safe.errors`` for the typed failures.
"""

from __future__ import annotations

from voscus.retry_safe._loop import claim_execution_with_approval
from voscus.retry_safe.claims import claim_execution

__all__ = ("claim_execution", "claim_execution_with_approval")
