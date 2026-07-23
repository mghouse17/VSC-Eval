"""Interceptor protocol and the request/response context objects.

Interceptors are a thin, ordered pipeline the transport runs around every HTTP
attempt. They may only add headers or emit logs — they never alter business
logic, never mutate the request body, and never compute domain state. Each HTTP
*attempt* (including retries) gets a fresh :class:`RequestContext`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

__all__ = ["RequestContext", "ResponseContext", "Interceptor"]


@dataclass
class RequestContext:  # pylint: disable=too-many-instance-attributes
    """Mutable per-attempt request state passed through the interceptor chain."""

    method: str
    path: str
    json: Any
    idempotency_key: str | None
    attempt: int
    headers: dict[str, str] = field(default_factory=dict)
    request_id: str | None = None
    start_time: float | None = None


@dataclass
class ResponseContext:
    """Outcome of a single attempt, passed to ``after_response`` hooks."""

    request: RequestContext
    status_code: int | None = None
    duration_ms: float | None = None
    error: BaseException | None = None
    will_retry: bool = False
    retry_reason: str | None = None


@runtime_checkable
class Interceptor(Protocol):
    """Add-headers / log-only hook run around each HTTP attempt."""

    def before_request(self, ctx: RequestContext) -> None:
        """Mutate ``ctx.headers`` (or record timing) before the attempt."""

    def after_response(self, ctx: ResponseContext) -> None:
        """Observe the attempt's outcome (logging only)."""


class BaseInterceptor:
    """No-op base so concrete interceptors override only what they need."""

    # pylint: disable=unused-argument
    def before_request(self, ctx: RequestContext) -> None:
        return None

    def after_response(self, ctx: ResponseContext) -> None:
        return None
