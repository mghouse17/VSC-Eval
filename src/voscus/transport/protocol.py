"""The injectable ``HttpTransport`` protocol + centralized header redaction (T1, T3).

Connectors depend only on this Protocol, never on a concrete client. Redaction is
owned here so credential-bearing headers can never reach a log or exception string,
whichever transport is in use.
"""

from __future__ import annotations

import re
from typing import Mapping, Protocol

from voscus.transport.models import HttpRequest, HttpResponse

__all__ = ["HttpTransport", "REDACTED", "redact_headers", "is_sensitive_header"]

REDACTED = "<redacted>"

# Header names whose values must never be logged/echoed. Mirrors the secret-name
# pattern used elsewhere in Voscus, kept self-contained so transport has no
# connector dependency.
_SENSITIVE_HEADER = re.compile(
    r"(?i)^(authorization|proxy-authorization|cookie|set-cookie|"
    r"x-amz-security-token|.*(?:api[_\-]?key|secret|token|password))$"
)


def is_sensitive_header(name: str) -> bool:
    """True if a header's value is credential-like and must be redacted."""
    return bool(_SENSITIVE_HEADER.match(name.strip()))


def redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return a copy with sensitive header values replaced by ``<redacted>``."""
    return {
        key: (REDACTED if is_sensitive_header(key) else value)
        for key, value in headers.items()
    }


class HttpTransport(Protocol):
    """A synchronous outbound HTTP transport (the only surface connectors use)."""

    def send(self, request: HttpRequest) -> HttpResponse:
        """Send one request and return the bounded response.

        Raises a ``voscus.transport.errors.TransportError`` subclass on a
        transport-level failure (timeout/connection/protocol/oversized). A non-2xx
        HTTP status is returned as an ``HttpResponse``, never raised.
        """
