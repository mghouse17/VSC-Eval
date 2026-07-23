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
