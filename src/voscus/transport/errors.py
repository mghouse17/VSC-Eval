"""Stable transport error vocabulary (httpx exceptions normalized here).

Only transport-level failures raise (timeout, connection, protocol, oversized
response). A non-2xx HTTP response is **not** an error at this layer — the transport
returns the ``HttpResponse`` and the caller maps status codes. Error messages never
contain credentials, headers, or response bodies.
"""

from __future__ import annotations

__all__ = [
    "TransportError",
    "TransportTimeoutError",
    "TransportConnectionError",
    "TransportProtocolError",
    "TransportTooLargeError",
]


class TransportError(Exception):
    """Base class for outbound HTTP transport failures."""

    code: str = "transport_error"


class TransportTimeoutError(TransportError):
    """The request exceeded its configured timeout."""

    code = "transport_timeout"


class TransportConnectionError(TransportError):
    """The connection could not be established."""

    code = "transport_connection_error"


class TransportProtocolError(TransportError):
    """The peer spoke a malformed/unexpected protocol."""

    code = "transport_protocol_error"


class TransportTooLargeError(TransportError):
    """The response exceeded the configured maximum size (aborted mid-stream)."""

    code = "transport_response_too_large"
