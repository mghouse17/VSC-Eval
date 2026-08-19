# Outage Behavior

**When an agent cannot obtain an authoritative response from Voscus, every mutation fails closed.**

This document is normative. It defines what a client must do when the control plane cannot answer,
and what Voscus guarantees about the state of the world afterwards. It covers *total* control-plane
outage — the router is unreachable, or the router is alive but the authoritative backends are not.

The single rule everything else follows from:

> Absence of an answer is never an answer. No outage condition may be interpreted as ALLOW, WARN,
> approval granted, or success.

---

## 1. Fail closed

A known mutation, and equally an unknown or unrecognized action, fails closed whenever no
authoritative Voscus response is obtained. All of the following are outage conditions:

| Condition | What the SDK raises |
|---|---|
| DNS failure (the router name does not resolve) | `VoscusConnectionError` |
| Connection refused | `VoscusConnectionError` |
| Connect or read timeout | `VoscusTimeoutError` |
| Malformed or incomplete response | `VoscusInvalidResponseError` |
| HTTP 502 / 503 / 504 | `VoscusServiceUnavailableError` |
| Router unavailable | `VoscusConnectionError` |
| Authoritative backend unavailable (router alive) | `VoscusServiceUnavailableError` |
| Unknown route | `VoscusNotFoundError` |
| Unknown operation body | `VoscusValidationError` (`400 invalid_request`) |

`VoscusTransportError` is the base of the connection and timeout classes; catching it covers both.

**A malformed response is an outage, not a caller error.** `VoscusInvalidResponseError` is raised for
a *success* status whose body cannot be decoded, or whose shape does not satisfy the model it claims
to be — including a list envelope that is absent or not a list. It is deliberately **not** a
`VoscusValidationError`: that class means *the caller sent something invalid* and is what an
authoritative `400` produces. Conflating the two would let a broken server look like a client bug.

For the same reason, a malformed collection response **raises** rather than returning an empty list.
An empty list is indistinguishable from "nothing pending", and inferring it from a response nobody
could parse is exactly the silent inference this contract forbids.

**An agent must never**, on any of these conditions: execute locally, contact a provider directly,
infer a disposition, enqueue deferred work, or blindly redispatch after recovery.

## 2. Retry behavior

Bounded retries are allowed **only** when all three hold:

1. the operation carries a valid idempotency key;
2. every attempt reuses **the exact same key**;
3. the retry policy already permits that failure class — connection errors, timeouts, and HTTP
   `408 / 429 / 502 / 503 / 504`. Note `500` is **not** retried.

A mutating request (`POST`/`PATCH`/`PUT`/`DELETE`) without an idempotency key is never retried. The
SDK generates one per logical call, outside the retry loop, so the header value is byte-identical
across every attempt of one call. Supplying a *new* key after a lost response is not a retry — it is
a second logical operation, and PR 1's attempt-linearity rules reject it.

After retry exhaustion the SDK:

- raises the existing typed transport or service-unavailable exception;
- stops the workflow;
- performs **no** local or provider fallback;
- creates **no** offline or deferred queue.

Recovery requires **explicit caller resubmission** after readiness returns. Nothing resumes by itself.

## 3. Pre-dispatch versus ambiguous dispatch

These two outcomes must never be conflated.

**Pre-dispatch outage — the request never reached Voscus.**

- No workspace, Git, shell, or provider effect occurs.
- No Execution or operation-ledger row is owed, because no request was ever received.
- Recovery does **not** automatically run the request.

**Possible post-dispatch outage — the request may have been dispatched.**

- Never claim zero effect.
- The outcome is preserved as **UNKNOWN** through the existing operation-ledger and reconciliation
  behavior (see `docs/execution-state-machine.md`).
- Never blindly redispatch. Resolution requires evidence through the recovery API.

The distinction is about *where the connection failed*, not about how it felt to the caller. A
connection refused by a stopped router is provably pre-dispatch. A read timeout after the request
body was accepted is not.

## 4. Approval behavior

**A pending or approved operation does not run merely because the service recovered.** An approval
authorizes a request; it does not schedule one. After an outage the caller must resubmit the exact
operation, with the same idempotency key and approval id, for anything to happen.

**An approval id supplied during an outage does not authorize local execution or bypass Voscus.** It
is an argument to a request that never arrived. Holding one confers no authority in the agent.

Recall also that an approval is a *single-use* execution authorization
(`docs/execution-state-machine.md`): resubmitting after recovery spends it exactly once, and a second
Execution presenting it is refused.

## 5. Health semantics

The two health endpoints answer different questions, and neither answers "may I mutate?".

**`/router-health` — router process liveness only.** A static `200`. It reports that nginx is
running and nothing else; it **stays `200` with every backend stopped**. It is never authorization
readiness.

**`/health` — the workspace-executor backend was reachable.** It routes through the router's
catch-all `location /` to the `voscus` service. Two precise limits:

- It **always returns HTTP `200` with `"status":"ok"` whenever it is reached.** `policy.loaded` is a
  field in the body, not a status code — a `200` does not mean policy is loaded.
- It observes **neither the provider gateway nor the Git transport**. A green `/health` while
  `voscus-provider-gateway` is stopped is expected, not a bug; `/github/operations` will return `502`
  at the same moment.

**Clients must not treat router liveness as authorization readiness.** Readiness for a specific
mutation is proven only by an authoritative typed response from that mutation's own route.

## 6. Router configuration

`containment/nginx.conf` enforces two properties (`docs/deployment.md`):

- **`proxy_next_upstream off`** — the router never silently retries a mutation against a second
  backend. Today each `proxy_pass` names a single service, so the directive is declarative; it
  becomes load-bearing the moment a backend name resolves to more than one address.
- **Finite, per-route timeouts** — every timeout is bounded, but the read timeout is sized *above*
  each backend's own budget (`930s` for `/shell/operations`, `180s` for `/git/operations`, `60s`
  elsewhere). Cutting a request off before its backend's limit would turn a mutation that actually
  completed into a client-side timeout, manufacturing the very UNKNOWN outcome §3 works to keep rare.

There is **no fallback upstream** and **no `error_page` rewriting**: a backend `503` carrying
`policy_not_loaded` must stay distinguishable from a router-level outage.

## 7. Agent exit contract

`scripts/production_agent_workflow.py` demonstrates the required client behavior. On any outage it:

- emits exactly one redacted checkpoint with `stage=control_plane_unavailable`, the failing
  operation name, and a **category from a closed vocabulary** — `timeout`, `connection_error`,
  `policy_not_loaded`, `invalid_response`, `service_unavailable`, `transport_error`. Never an
  exception message, request body, response, or credential;
- exits **`69`** (`EX_UNAVAILABLE`), distinct from `2` (invariant failure), `3` (terminal approval)
  and `75` (approval pending), so an operator can tell "Voscus could not answer" from "Voscus
  answered no";
- stops immediately, performing no lifecycle completion and no downstream stage.
