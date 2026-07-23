"""Structured-logging interceptor.

Emits one ``voscus_sdk`` record before each attempt and one after, with
structured ``extra=`` fields (method, path, attempt, status, duration, request
id, idempotency key, retry reason). The API key is never logged; request/
response payloads are logged only when ``log_payloads`` is enabled, and then
only after recursive redaction.
"""

from __future__ import annotations

from voscus_sdk.interceptors.base import BaseInterceptor, RequestContext, ResponseContext
from voscus_sdk.logging import logger, redact

__all__ = ["StructuredLoggingInterceptor"]


class StructuredLoggingInterceptor(BaseInterceptor):
    """Log the start and outcome of each HTTP attempt with structured fields."""

    __slots__ = ("_log_payloads",)

    def __init__(self, *, log_payloads: bool = False) -> None:
        self._log_payloads = log_payloads

    def before_request(self, ctx: RequestContext) -> None:
        extra = {
            "method": ctx.method,
            "path": ctx.path,
            "attempt": ctx.attempt,
            "request_id": ctx.request_id,
            "idempotency_key": ctx.idempotency_key,
        }
        if self._log_payloads and ctx.json is not None:
            extra["payload"] = redact(ctx.json)
        logger.debug("voscus_sdk.request", extra=extra)

    def after_response(self, ctx: ResponseContext) -> None:
        req = ctx.request
        extra = {
            "method": req.method,
            "path": req.path,
            "attempt": req.attempt,
            "request_id": req.request_id,
            "idempotency_key": req.idempotency_key,
            "status_code": ctx.status_code,
            "duration_ms": ctx.duration_ms,
            "will_retry": ctx.will_retry,
            "retry_reason": ctx.retry_reason,
            "error_type": type(ctx.error).__name__ if ctx.error is not None else None,
        }
        if ctx.error is not None:
            logger.warning("voscus_sdk.response_error", extra=extra)
        else:
            logger.info("voscus_sdk.response", extra=extra)
