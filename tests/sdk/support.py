"""Shared helpers for the voscus_sdk unit tests.

Everything here builds on ``httpx.MockTransport`` (transport-level fakes) — no
real socket is opened by the unit suite. The live end-to-end suite
(``test_integration.py``) is the only place a real server runs.
"""

from __future__ import annotations

from typing import Any, Callable, Sequence

import httpx

from voscus_sdk.client import VoscusClient
from voscus_sdk.config import ClientConfig
from voscus_sdk.resources.approvals import Approvals
from voscus_sdk.resources.executions import Executions
from voscus_sdk.transport.http import HttpTransport

BASE_URL = "https://voscus.test"
API_KEY = "super-secret-agent-key"

Handler = Callable[[httpx.Request], httpx.Response]


def make_client(handler: Handler, **kwargs: Any) -> VoscusClient:
    """A VoscusClient whose transport is a MockTransport running ``handler``."""
    return VoscusClient(
        api_key=API_KEY,
        base_url=BASE_URL,
        transport=httpx.MockTransport(handler),
        **kwargs,
    )


def make_transport(
    handler: Handler,
    *,
    config: ClientConfig | None = None,
    sleep: Callable[[float], None] | None = None,
    retry_policy: Any = None,
    interceptors: Sequence[Any] | None = None,
) -> HttpTransport:
    """A bare HttpTransport over a MockTransport, with an injectable no-op sleep."""
    cfg = config or ClientConfig(api_key=API_KEY, base_url=BASE_URL)
    return HttpTransport(
        cfg,
        transport=httpx.MockTransport(handler),
        sleep=sleep if sleep is not None else (lambda _delay: None),
        retry_policy=retry_policy,
        interceptors=interceptors,
    )


class SleepRecorder:
    """Records the delays passed to a transport's sleep seam (no real waiting)."""

    def __init__(self) -> None:
        self.delays: list[float] = []

    def __call__(self, delay: float) -> None:
        self.delays.append(delay)


class MaxJitterRng:
    """Deterministic RNG stand-in: ``uniform(a, b)`` always returns the upper
    bound ``b``, so backoff windows can be asserted exactly."""

    def uniform(self, _a: float, b: float) -> float:  # noqa: D401 - stub
        return b


def queue_handler(
    responses: Sequence[Any],
    *,
    record: list[httpx.Request] | None = None,
) -> Handler:
    """Return a handler that yields ``responses`` in order.

    Each item is either an ``httpx.Response`` (returned) or an ``Exception``
    instance (raised — to simulate a transport failure). The last item is reused
    once the queue is exhausted, so a handler never runs out mid-retry.
    """
    state = {"i": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if record is not None:
            # Force the body to be readable/recorded before returning.
            request.read()
            record.append(request)
        idx = min(state["i"], len(responses) - 1)
        state["i"] += 1
        item = responses[idx]
        if isinstance(item, Exception):
            raise item
        return item

    return handler


def evaluation_body(
    *,
    decision: str = "ALLOW",
    policy_decision: str | None = None,
    request_id: str = "req_server_generated",
    **overrides: Any,
) -> dict[str, Any]:
    """A realistic ``/decisions`` | ``/evaluate`` response envelope."""
    body: dict[str, Any] = {
        "decision": decision,
        "triggered_rules": [],
        "risk_scores": {
            "security_risk": 0.0,
            "operational_risk": 0.0,
            "compliance_risk": 0.0,
            "financial_risk": 0.0,
            "weights": {"security": 0.15, "operational": 0.8, "compliance": 0.05},
            "overall_risk": 0.0,
        },
        "blast_radius": {
            "scope": "team",
            "affected_systems": ["github"],
            "affected_users": None,
            "is_reversible": True,
            "recovery_difficulty": "easy",
            "recovery_time_minutes": 30,
            "human_summary": "…",
            "version": "1.0",
            "calculation_source": "heuristic",
        },
        "explanation": "Allowed because no blocking policy matched",
        "policy_decision": policy_decision or decision,
        "risk_threshold_triggered": None,
        "policy_version": "test-policy-1",
        "payload_scan_stop_reason": None,
        "reasons": [],
        "rich_explanation": {"narrative": "…", "version": "1.0", "source": "template"},
        "facts_source": "unverified_input",
        "request_id": request_id,
    }
    body.update(overrides)
    return body


def error_body(code: str, message: str, request_id: str = "req_err") -> dict[str, Any]:
    """The server's standard error envelope."""
    return {"error": {"code": code, "message": message}, "request_id": request_id}


def sample_action() -> dict[str, Any]:
    """A minimal engine Action mapping accepted by the evaluation endpoints."""
    return {
        "agent_id": "test-agent",
        "action_type": "code_write",
        "execution_scope": "team",
        "target_system": "github",
        "target_resource": "repo:org/project",
    }


def approval_body(
    *, status: str = "pending", approval_id: str = "ap_1", **overrides: Any
) -> dict[str, Any]:
    """A canonical Approval response body."""
    body: dict[str, Any] = {
        "approval_id": approval_id,
        "decision_id": "dec_1",
        "action_id": "act_1",
        "status": status,
        "reviewer": None,
        "requested_at": "2026-07-22T10:00:00Z",
    }
    body.update(overrides)
    return body


def execution_body(
    *, status: str = "executing", execution_id: str = "ex_1", **overrides: Any
) -> dict[str, Any]:
    """A canonical Execution response body."""
    body: dict[str, Any] = {
        "execution_id": execution_id,
        "action_id": "act_1",
        "decision_id": "dec_1",
        "status": status,
    }
    body.update(overrides)
    return body


def execution_lease_body(
    *, execution_id: str = "ex_1", lease_owner: str = "sdk:test-worker",
    fencing_token: int = 1,
) -> dict[str, Any]:
    """A canonical execution lease response body."""
    return {
        "execution_id": execution_id,
        "lease_owner": lease_owner,
        "fencing_token": fencing_token,
        "lease_expires_at": "2026-08-01T12:05:00Z",
        "execution_deadline_at": "2026-08-01T13:00:00Z",
        "request_id": "req_lease",
    }


class FakeClock:
    """Deterministic monotonic clock + sleeper for polling tests (no real sleep).

    ``time()`` returns the current value; ``sleep(seconds)`` records the delay and
    advances the clock by exactly that amount — modelling monotonic time so a
    bounded polling loop terminates deterministically.
    """

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def make_approvals(
    handler: Handler,
    *,
    clock: Callable[[], float] | None = None,
    sleep: Callable[[float], None] | None = None,
    config: ClientConfig | None = None,
) -> Any:
    """An Approvals resource over a MockTransport, with injected clock/sleep."""
    cfg = config or ClientConfig(api_key=API_KEY, base_url=BASE_URL)
    # No-op transport sleep so transport-level retries never really sleep in tests.
    transport = HttpTransport(
        cfg, transport=httpx.MockTransport(handler), sleep=lambda _d: None
    )
    kwargs: dict[str, Any] = {}
    if clock is not None:
        kwargs["clock"] = clock
    if sleep is not None:
        kwargs["sleep"] = sleep
    return Approvals(transport, cfg, **kwargs)


def make_executions(handler: Handler, *, config: ClientConfig | None = None) -> Any:
    """An Executions resource over a MockTransport (pending-route fixtures)."""
    cfg = config or ClientConfig(api_key=API_KEY, base_url=BASE_URL)
    transport = HttpTransport(
        cfg, transport=httpx.MockTransport(handler), sleep=lambda _d: None
    )
    return Executions(transport, cfg)
