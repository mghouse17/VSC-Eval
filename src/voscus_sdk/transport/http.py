"""The synchronous HTTP transport: one httpx.Client + interceptor pipeline.

:class:`HttpTransport` owns a single pooled ``httpx.Client`` and runs every
request through the interceptor chain (auth, per-attempt request id, idempotency,
structured logging), applying the retry policy between attempts. It maps transport
failures and error envelopes to the SDK's typed exceptions and returns a small
:class:`TransportResponse` for successful calls.

A fresh ``X-Request-ID`` is generated per attempt; the same ``Idempotency-Key``
(when supplied) is reused across a mutation's retries. The ``sleep`` and RNG
seams are injectable so tests can assert backoff without real waiting.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

import httpx

from voscus_sdk.config import ClientConfig
from voscus_sdk.exceptions import (
    VoscusConnectionError,
    VoscusInvalidResponseError,
    VoscusTimeoutError,
    map_error,
)
from voscus_sdk.interceptors.base import Interceptor, RequestContext, ResponseContext
from voscus_sdk.transport.retries import RetryPolicy, parse_retry_after

__all__ = ["HttpTransport", "TransportResponse"]


@dataclass(frozen=True, slots=True)
class TransportResponse:
    """A successful HTTP response, decoded and tagged with tracing ids."""

    status_code: int
    body: Any
    request_id: str | None
    idempotency_key: str | None
    headers: Mapping[str, str]


def _default_interceptors(config: ClientConfig) -> list[Interceptor]:
    """Auth -> request-id -> idempotency -> logging, in run order.

    Imported lazily to avoid an import cycle: the concrete interceptors reach
    back into ``voscus_sdk.transport`` (BearerAuth), so importing them at module
    top level would form a loop through the package ``__init__`` files.
    """
    # pylint: disable=import-outside-toplevel
    from voscus_sdk.interceptors.authentication import AuthenticationInterceptor
    from voscus_sdk.interceptors.idempotency import IdempotencyInterceptor
    from voscus_sdk.interceptors.logging import StructuredLoggingInterceptor
    from voscus_sdk.interceptors.request_id import RequestIdInterceptor

    return [
        AuthenticationInterceptor(config.api_key),
        RequestIdInterceptor(),
        IdempotencyInterceptor(),
        StructuredLoggingInterceptor(log_payloads=config.log_payloads),
    ]


class HttpTransport:
    """Owns the httpx client and executes requests with retries + interceptors."""

    def __init__(  # pylint: disable=too-many-arguments
        self,
        config: ClientConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        interceptors: Sequence[Interceptor] | None = None,
        retry_policy: RetryPolicy | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._config = config
        self._interceptors: list[Interceptor] = (
            list(interceptors) if interceptors is not None else _default_interceptors(config)
        )
        self._retry = retry_policy or RetryPolicy(
            max_retries=config.max_retries,
            base_delay=config.base_delay,
            max_delay=config.max_delay,
        )
        self._sleep = sleep
        self._client = httpx.Client(
            base_url=config.base_url,
            timeout=config.timeout,
            headers={
                "User-Agent": config.user_agent,
                "Accept": "application/json",
            },
            transport=transport,
        )

    # -- lifecycle ---------------------------------------------------------

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "HttpTransport":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # -- request -----------------------------------------------------------

    def request(  # pylint: disable=too-many-arguments
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        idempotency_key: str | None = None,
        project_key: str | None = None,
    ) -> TransportResponse:
        """Execute a request with retries and return the decoded response.

        Raises a typed :class:`~voscus_sdk.exceptions.VoscusError` on transport
        failure or an error status that is not (or no longer) retryable.
        """
        # pylint: disable=too-many-locals
        method = method.upper()
        attempt = 0
        while True:
            ctx = RequestContext(
                method=method,
                path=path,
                json=json,
                idempotency_key=idempotency_key,
                attempt=attempt,
                # The correctly-named header. The server also accepts the
                # legacy X-Voscus-Project-ID spelling, but this client only
                # emits one so the two can never disagree on the wire.
                headers=(
                    {"X-Voscus-Project-Key": project_key}
                    if project_key is not None else {}
                ),
            )
            for interceptor in self._interceptors:
                interceptor.before_request(ctx)

            start = time.monotonic()
            try:
                response = self._client.request(
                    method, path, json=json, headers=ctx.headers
                )
            except httpx.TimeoutException as exc:
                retry = self._handle_exception(ctx, exc, start, reason="timeout")
                if retry:
                    attempt += 1
                    continue
                raise VoscusTimeoutError("Request timed out") from exc
            except httpx.HTTPError as exc:
                retry = self._handle_exception(ctx, exc, start, reason="connection_error")
                if retry:
                    attempt += 1
                    continue
                raise VoscusConnectionError("Failed to connect to the Voscus API") from exc

            duration_ms = (time.monotonic() - start) * 1000.0
            status = response.status_code
            if status < 400:
                self._emit_response(ctx, status_code=status, duration_ms=duration_ms)
                return self._parse_success(response, ctx)

            # Error status: consult the retry policy, then map to a typed error.
            retry_after = parse_retry_after(response.headers.get("Retry-After"))
            decision = self._retry.on_status(
                status_code=status,
                attempt=attempt,
                method=method,
                idempotency_key=idempotency_key,
                retry_after=retry_after,
            )
            self._emit_response(
                ctx,
                status_code=status,
                duration_ms=duration_ms,
                will_retry=decision.retry,
                retry_reason=decision.reason,
            )
            if decision.retry:
                self._sleep(decision.delay)
                attempt += 1
                continue
            raise map_error(
                status,
                _safe_json(response),
                request_id=ctx.request_id,
                retry_after=retry_after,
            )

    # -- helpers -----------------------------------------------------------

    def _handle_exception(
        self,
        ctx: RequestContext,
        exc: BaseException,
        start: float,
        *,
        reason: str,
    ) -> bool:
        """Run after_response hooks for a transport failure; return retry?."""
        duration_ms = (time.monotonic() - start) * 1000.0
        decision = self._retry.on_exception(
            attempt=ctx.attempt,
            method=ctx.method,
            idempotency_key=ctx.idempotency_key,
            reason=reason,
        )
        self._emit_response(
            ctx,
            status_code=None,
            duration_ms=duration_ms,
            error=exc,
            will_retry=decision.retry,
            retry_reason=decision.reason,
        )
        if decision.retry:
            self._sleep(decision.delay)
            return True
        return False

    def _emit_response(  # pylint: disable=too-many-arguments
        self,
        ctx: RequestContext,
        *,
        status_code: int | None,
        duration_ms: float,
        error: BaseException | None = None,
        will_retry: bool = False,
        retry_reason: str | None = None,
    ) -> None:
        rctx = ResponseContext(
            request=ctx,
            status_code=status_code,
            duration_ms=duration_ms,
            error=error,
            will_retry=will_retry,
            retry_reason=retry_reason,
        )
        for interceptor in self._interceptors:
            interceptor.after_response(rctx)

    @staticmethod
    def _parse_success(response: httpx.Response, ctx: RequestContext) -> TransportResponse:
        # response.json() DIRECTLY, not _safe_json: that helper collapses three
        # different situations into one None — undecodable JSON, an empty body,
        # and a valid JSON `null`. Only the first two are malformed, and a
        # success status that cannot be decoded is an outage condition, never a
        # quietly empty result. _safe_json remains correct on the ERROR path,
        # where degrading to None still lets map_error classify a bodyless 502.
        try:
            body = response.json()
        except ValueError as exc:
            raise VoscusInvalidResponseError(
                "The Voscus API returned an invalid response"
            ) from exc
        request_id = None
        if isinstance(body, Mapping):
            raw_rid = body.get("request_id")
            request_id = raw_rid if isinstance(raw_rid, str) else None
        return TransportResponse(
            status_code=response.status_code,
            body=body,
            request_id=request_id or ctx.request_id,
            idempotency_key=ctx.idempotency_key,
            headers=dict(response.headers),
        )


def _safe_json(response: httpx.Response) -> Any:
    """Decode a JSON body, returning ``None`` if it is absent/unparseable."""
    try:
        return response.json()
    except ValueError:
        return None
