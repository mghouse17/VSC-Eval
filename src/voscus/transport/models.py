"""Transport-neutral HTTP request/response value objects.

Plain, immutable dataclasses that carry everything a connector needs to make an
outbound call and read the result — and **nothing** from the underlying HTTP
library. ``httpx.Client``/``Request``/``Response`` never cross this boundary.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

__all__ = ["HttpRequest", "HttpResponse", "header_value"]


@dataclass(frozen=True, kw_only=True)
class HttpRequest:
    """An outbound HTTP request the transport will send verbatim.

    ``url`` is an absolute URL the caller has already validated (host/scheme/path);
    the transport does not construct or rewrite it and never follows redirects.
    """

    method: str
    url: str
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes | None = None


@dataclass(frozen=True, kw_only=True)
class HttpResponse:
    """The result of an outbound call (body already bounded by the transport)."""

    status_code: int
    headers: Mapping[str, str]
    body: bytes

    def header(self, name: str) -> str | None:
        """Case-insensitive header lookup."""
        return header_value(self.headers, name)


def header_value(headers: Mapping[str, str], name: str) -> str | None:
    """Case-insensitive lookup over a header mapping."""
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return None
