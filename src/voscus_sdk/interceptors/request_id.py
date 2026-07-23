"""Interceptor that stamps a fresh ``X-Request-ID`` on every attempt.

A new ``req_<uuidv7>`` is minted per attempt (retries included) so each physical
HTTP attempt is independently traceable, matching the server's per-request id
semantics.
"""

from __future__ import annotations

from voscus_sdk.identifiers import generate_request_id
from voscus_sdk.interceptors.base import BaseInterceptor, RequestContext

__all__ = ["RequestIdInterceptor", "REQUEST_ID_HEADER"]

REQUEST_ID_HEADER = "X-Request-ID"


class RequestIdInterceptor(BaseInterceptor):
    """Generate and attach a per-attempt ``X-Request-ID`` header."""

    def before_request(self, ctx: RequestContext) -> None:
        request_id = generate_request_id()
        ctx.request_id = request_id
        ctx.headers[REQUEST_ID_HEADER] = request_id
