"""``HttpxTransport`` — the single, lifecycle-managed httpx-backed transport (T2).

This is the **only** module in the server that imports ``httpx``. One reusable
``httpx.Client`` is created per instance with TLS verification on, redirects
disabled, ``trust_env=False`` (no ambient proxy/netrc), bounded timeouts, and
connection pooling. The response is read via ``client.stream(...)`` and aborted the
moment it exceeds ``max_response_bytes`` — an oversized/hostile body is never fully
buffered. The application owns exactly one instance (created at startup, ``close``d
once at shutdown) and injects it; connectors never construct their own.
"""

from __future__ import annotations

import httpx

from voscus.transport.errors import (
    TransportConnectionError,
    TransportProtocolError,
    TransportTimeoutError,
    TransportTooLargeError,
)
from voscus.transport.models import HttpRequest, HttpResponse

__all__ = ["HttpxTransport"]

_DEFAULT_TIMEOUT_SECONDS = 30.0
_DEFAULT_MAX_RESPONSE_BYTES = 10_485_760  # 10 MiB
_DEFAULT_MAX_CONNECTIONS = 10


class HttpxTransport:
    """A fail-safe, streaming, single-client outbound transport."""

    def __init__(
        self,
        *,
        timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
        verify: bool = True,
        max_connections: int = _DEFAULT_MAX_CONNECTIONS,
        _transport: "httpx.BaseTransport | None" = None,
    ) -> None:
        # ``_transport`` is a test-only seam (e.g. httpx.MockTransport); production
        # always uses the real networked client below.
        if max_response_bytes < 1:
            raise ValueError("max_response_bytes must be a positive integer")
        self._max_response_bytes = max_response_bytes
        self._client = httpx.Client(
            follow_redirects=False,          # never follow redirects (SSRF/auth-leak)
            trust_env=False,                 # ignore ambient proxies / netrc
            verify=verify,                   # TLS verification on
            timeout=httpx.Timeout(timeout_seconds),
            limits=httpx.Limits(max_connections=max_connections),
            transport=_transport,
        )

    def send(self, request: HttpRequest) -> HttpResponse:
        """Send one request, reading at most ``max_response_bytes`` (streamed)."""
        try:
            with self._client.stream(
                request.method, request.url,
                headers=dict(request.headers), content=request.body,
            ) as response:
                body = self._read_bounded(response)  # may raise TransportTooLargeError
                headers = dict(response.headers.items())
                return HttpResponse(
                    status_code=response.status_code, headers=headers, body=body
                )
        except httpx.TimeoutException as exc:
            raise TransportTimeoutError("the request timed out") from exc
        except (httpx.ConnectError, httpx.NetworkError) as exc:
            raise TransportConnectionError("the connection failed") from exc
        except httpx.HTTPError as exc:
            raise TransportProtocolError("the response could not be read") from exc

    def _read_bounded(self, response: "httpx.Response") -> bytes:
        chunks: list[bytes] = []
        total = 0
        for chunk in response.iter_bytes():
            total += len(chunk)
            if total > self._max_response_bytes:
                raise TransportTooLargeError("the response exceeded the size limit")
            chunks.append(chunk)
        return b"".join(chunks)

    def close(self) -> None:
        """Close the underlying client + connection pool (call once at shutdown)."""
        self._client.close()

    def __enter__(self) -> "HttpxTransport":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
