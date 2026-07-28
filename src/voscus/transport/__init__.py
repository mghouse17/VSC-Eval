"""Voscus shared outbound HTTP transport (server infrastructure).

An injectable ``HttpTransport`` abstraction over a single, lifecycle-managed
``httpx.Client``. This is the **only** place the server runtime uses ``httpx``;
outbound connectors (GitHub gateway today; GitLab/Jira/Slack tomorrow) depend on
``HttpTransport`` and reuse this rather than building parallel HTTP clients.
"""

from __future__ import annotations

from voscus.transport.errors import (
    TransportConnectionError,
    TransportError,
    TransportProtocolError,
    TransportTimeoutError,
    TransportTooLargeError,
)
from voscus.transport.httpx_transport import HttpxTransport
from voscus.transport.models import HttpRequest, HttpResponse, header_value
from voscus.transport.protocol import (
    REDACTED,
    HttpTransport,
    is_sensitive_header,
    redact_headers,
)

__all__ = [
    "HttpTransport",
    "HttpxTransport",
    "HttpRequest",
    "HttpResponse",
    "header_value",
    "redact_headers",
    "is_sensitive_header",
    "REDACTED",
    "TransportError",
    "TransportTimeoutError",
    "TransportConnectionError",
    "TransportProtocolError",
    "TransportTooLargeError",
]
