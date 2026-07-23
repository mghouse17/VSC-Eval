"""Interceptor that attaches the ``Idempotency-Key`` header for mutations.

The key is chosen once per logical mutation (by the transport) and passed
through the context, so it is reused across all retries of that mutation — the
server can therefore collapse duplicate attempts. Non-mutating requests carry no
idempotency key.
"""

from __future__ import annotations

from voscus_sdk.interceptors.base import BaseInterceptor, RequestContext

__all__ = ["IdempotencyInterceptor", "IDEMPOTENCY_KEY_HEADER"]

IDEMPOTENCY_KEY_HEADER = "Idempotency-Key"


class IdempotencyInterceptor(BaseInterceptor):
    """Attach ``Idempotency-Key`` when the attempt carries one."""

    def before_request(self, ctx: RequestContext) -> None:
        if ctx.idempotency_key:
            ctx.headers[IDEMPOTENCY_KEY_HEADER] = ctx.idempotency_key
