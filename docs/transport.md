# Shared HTTP Transport (`voscus.transport`)

`voscus.transport` is the Voscus server's **shared, injectable outbound HTTP
abstraction**. It is the **only** place the server runtime uses `httpx`. Outbound
connectors (the GitHub gateway today; GitLab / Jira / Slack tomorrow) depend on the
`HttpTransport` protocol and reuse this — they never build parallel HTTP clients or
import `httpx` directly.

> `httpx` is a declared **server runtime** dependency (see `requirements.txt`). The
> SDK (`voscus_sdk`) also uses `httpx`; that usage is unchanged. Any module outside
> `voscus/transport` importing `httpx` is a policy violation and is caught by a test.

## Surface

```python
class HttpTransport(Protocol):
    def send(self, request: HttpRequest) -> HttpResponse: ...
```

`HttpRequest` (method, url, headers, body) and `HttpResponse` (status_code, headers,
body) are plain frozen dataclasses. `httpx.Client`/`Request`/`Response` **never**
cross this boundary — callers see only these value objects.

## `HttpxTransport` (the production implementation, T2)

A single, **lifecycle-managed** `httpx.Client` per instance with:

- **TLS verification on**;
- **`follow_redirects=False`** — redirects are never followed (SSRF / auth-leak);
- **`trust_env=False`** — no ambient proxy / `netrc`;
- bounded connect/read/write/pool timeouts + connection pooling;
- a **streamed, bounded read** (`client.stream(...)`, aborting at
  `max_response_bytes` **before** buffering the full body — an oversized/hostile
  response is never fully materialized);
- normalized errors: `httpx` exceptions become `TransportTimeoutError`,
  `TransportConnectionError`, `TransportProtocolError`, or `TransportTooLargeError`.

A **non-2xx HTTP status is not an error** at this layer — it is returned as an
`HttpResponse`; only transport-level failures raise. Status-code mapping is the
caller's responsibility.

## Lifecycle ownership

The application creates **exactly one** `HttpxTransport` at startup and `close()`s
it **once** at shutdown (it is a context manager). The single instance is injected
into and shared by any gateways/connectors; they never construct their own client
or connection pool. Tests inject a fake transport (e.g. over `httpx.MockTransport`),
so no test performs a real network call.

## Redaction (T3)

The package owns credential redaction: `redact_headers` / `is_sensitive_header`
replace `Authorization`, `Proxy-Authorization`, `Cookie`, and secret-named header
values with `<redacted>`, so a credential-bearing header can never reach a log or
exception string regardless of the transport in use. The transport never logs
request/response bodies.
