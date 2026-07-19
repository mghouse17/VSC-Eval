"""Performance-budget tests (Task 4.7).

These are RELEASE-GATE / local checks, not ordinary correctness tests. They are
marked ``@pytest.mark.performance`` and EXCLUDED from the default suite via the
``-m "not performance"`` default in pyproject.toml. Run them explicitly:

    python -m pytest -m performance -q

Budgets (see docs/testing.md):
    /evaluate endpoint (p95)   < 100 ms
    policy evaluation (median) <  10 ms
    risk scoring (median)      <   5 ms

All setup (app/client construction, policy loading, action building) happens
OUTSIDE the timed function. Timing uses time.perf_counter with a warmup, and
budgets are asserted on median/p95 (never max) to absorb shared-runner noise.
No sleeps, no network, no Docker.
"""

from __future__ import annotations

import math
import statistics
import time
from typing import Callable

import pytest

from tests.factories import make_action
from voscus.app import create_app
from voscus.config import Config
from voscus.engine.policy_engine import evaluate_policy, load_policy_file
from voscus.engine.risk_engine import calculate_risk_score

pytestmark = pytest.mark.performance

_POLICY_PATH = "policies/default.yaml"


def _measure(fn: Callable[[], object], *, warmup: int = 5, iterations: int = 50) -> list[float]:
    """Return per-iteration wall times (seconds) after a warmup, using perf_counter."""
    for _ in range(warmup):
        fn()
    timings: list[float] = []
    for _ in range(iterations):
        start = time.perf_counter()
        fn()
        timings.append(time.perf_counter() - start)
    return timings


def _median_ms(samples: list[float]) -> float:
    return statistics.median(samples) * 1000.0


def _p95_ms(samples: list[float]) -> float:
    ordered = sorted(samples)
    index = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return ordered[index] * 1000.0


class _PerfConfig(Config):
    TESTING = True
    VOSCUS_AGENT_KEYS = {"perf-key": "perf-agent"}
    VOSCUS_POLICY_PATH = _POLICY_PATH
    VOSCUS_DB_PATH = ":memory:"
    MAX_CONTENT_LENGTH = 1_048_576


@pytest.fixture(name="policy_set", scope="module")
def _policy_set():
    return load_policy_file(_POLICY_PATH)


@pytest.fixture(name="action", scope="module")
def _action():
    return make_action(action_type="code_write", execution_scope="repository")


def test_evaluate_endpoint_p95_under_100ms():
    # App + client built OUTSIDE the timed loop — startup is never measured.
    client = create_app(_PerfConfig).test_client()
    body = {
        "action": make_action(agent_id="perf-agent").to_dict(),
    }
    headers = {"X-Voscus-API-Key": "perf-key"}

    def _call():
        response = client.post("/evaluate", json=body, headers=headers)
        assert response.status_code == 200

    p95 = _p95_ms(_measure(_call))
    assert p95 < 100.0, f"/evaluate p95 was {p95:.2f}ms (budget 100ms)"
    print(f"\n/evaluate p95: {p95:.2f}ms (budget 100ms)")


def test_policy_evaluation_median_under_10ms(policy_set, action):
    median = _median_ms(_measure(lambda: evaluate_policy(action, policy_set)))
    assert median < 10.0, f"policy evaluation median was {median:.3f}ms (budget 10ms)"
    print(f"\npolicy evaluation median: {median:.3f}ms (budget 10ms)")


def test_risk_scoring_median_under_5ms(action):
    median = _median_ms(
        _measure(lambda: calculate_risk_score(action, policy_violation=False))
    )
    assert median < 5.0, f"risk scoring median was {median:.3f}ms (budget 5ms)"
    print(f"\nrisk scoring median: {median:.3f}ms (budget 5ms)")
