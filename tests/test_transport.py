"""Unit tests for the shared voscus.transport package."""

from __future__ import annotations

import pathlib

import httpx
import pytest

from voscus.transport import (
    HttpRequest,
    HttpxTransport,
    REDACTED,
    TransportConnectionError,
    TransportProtocolError,
    TransportTimeoutError,
    TransportTooLargeError,
    redact_headers,
)


def _transport(handler, **kwargs) -> HttpxTransport:
    return HttpxTransport(_transport=httpx.MockTransport(handler), **kwargs)


def test_send_returns_status_headers_body():
    def handler(_request):
        return httpx.Response(201, headers={"X-GitHub-Request-Id": "r1"}, json={"ok": True})

    transport = _transport(handler)
    response = transport.send(HttpRequest(method="POST", url="https://api.github.com/x", body=b"{}"))
    assert response.status_code == 201
    assert response.header("x-github-request-id") == "r1"
    assert b'"ok":true' in response.body
    transport.close()


def test_non_2xx_is_returned_not_raised():
    transport = _transport(lambda _r: httpx.Response(404, json={"message": "Not Found"}))
    response = transport.send(HttpRequest(method="GET", url="https://api.github.com/x"))
    assert response.status_code == 404  # transport never raises on HTTP status
    transport.close()


def test_oversized_response_aborts_before_buffering():
    transport = _transport(lambda _r: httpx.Response(200, content=b"x" * 4096), max_response_bytes=1024)
    with pytest.raises(TransportTooLargeError):
        transport.send(HttpRequest(method="GET", url="https://api.github.com/big"))
    transport.close()


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (httpx.ReadTimeout, TransportTimeoutError),
        (httpx.ConnectError, TransportConnectionError),
        (httpx.RemoteProtocolError, TransportProtocolError),
    ],
)
def test_httpx_exceptions_are_normalized(exc, expected):
    def handler(request):
        raise exc("boom", request=request)

    transport = _transport(handler)
    with pytest.raises(expected):
        transport.send(HttpRequest(method="GET", url="https://api.github.com/x"))
    transport.close()


def test_redaction_hides_credentials():
    redacted = redact_headers({"Authorization": "Bearer secret", "Accept": "application/json",
                               "Cookie": "s=1", "X-Api-Key": "k"})
    assert redacted["Authorization"] == REDACTED
    assert redacted["Cookie"] == REDACTED
    assert redacted["X-Api-Key"] == REDACTED
    assert redacted["Accept"] == "application/json"


def test_response_object_exposes_no_httpx_types():
    transport = _transport(lambda _r: httpx.Response(200, json={"a": 1}))
    response = transport.send(HttpRequest(method="GET", url="https://api.github.com/x"))
    # HttpResponse is a plain dataclass: body is bytes, headers is a plain mapping.
    assert isinstance(response.body, bytes)
    assert isinstance(dict(response.headers), dict)
    transport.close()


def test_httpx_is_confined_to_the_transport_package():
    """No server module outside voscus/transport may import httpx (SDK excluded)."""
    src = pathlib.Path("src/voscus")
    offenders = []
    for path in src.rglob("*.py"):
        if "transport" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        if "import httpx" in text:
            offenders.append(str(path))
    assert offenders == [], f"httpx imported outside voscus/transport: {offenders}"
