"""Retry policy: retryable vs terminal statuses, backoff, Retry-After, request ids."""

from __future__ import annotations

import httpx
import pytest

from tests.sdk.support import (
    API_KEY,
    BASE_URL,
    MaxJitterRng,
    SleepRecorder,
    error_body,
    evaluation_body,
    make_transport,
    queue_handler,
)
from voscus_sdk.config import ClientConfig
from voscus_sdk.exceptions import (
    VoscusAuthenticationError,
    VoscusConnectionError,
    VoscusRateLimitError,
    VoscusServiceUnavailableError,
    VoscusValidationError,
)
from voscus_sdk.interceptors.request_id import REQUEST_ID_HEADER
from voscus_sdk.transport.retries import RetryPolicy


def _policy(**kwargs):
    defaults = {"max_retries": 2, "base_delay": 0.25, "max_delay": 4.0, "rng": MaxJitterRng()}
    defaults.update(kwargs)
    return RetryPolicy(**defaults)


def test_get_retries_transient_status_then_succeeds():
    record: list[httpx.Request] = []
    handler = queue_handler(
        [
            httpx.Response(503, json=error_body("policy_not_loaded", "no")),
            httpx.Response(503, json=error_body("policy_not_loaded", "no")),
            httpx.Response(200, json=evaluation_body()),
        ],
        record=record,
    )
    transport = make_transport(handler, retry_policy=_policy())
    response = transport.request("GET", "/health")
    assert response.status_code == 200
    assert len(record) == 3  # two retries then success


def test_get_retries_connection_error_then_succeeds():
    record: list[httpx.Request] = []
    handler = queue_handler(
        [
            httpx.ConnectError("refused"),
            httpx.Response(200, json=evaluation_body()),
        ],
        record=record,
    )
    transport = make_transport(handler, retry_policy=_policy())
    response = transport.request("GET", "/health")
    assert response.status_code == 200
    assert len(record) == 2


def test_connection_error_exhausts_retries_and_raises():
    record: list[httpx.Request] = []
    handler = queue_handler([httpx.ConnectError("refused")], record=record)
    transport = make_transport(handler, retry_policy=_policy(max_retries=2))
    with pytest.raises(VoscusConnectionError):
        transport.request("GET", "/health")
    assert len(record) == 3  # initial + 2 retries


@pytest.mark.parametrize(
    "status,code,exc",
    [
        (400, "invalid_action", VoscusValidationError),
        (401, "invalid_api_key", VoscusAuthenticationError),
        (403, "agent_id_mismatch", VoscusAuthenticationError),
    ],
)
def test_non_retryable_statuses_fail_immediately(status, code, exc):
    record: list[httpx.Request] = []
    handler = queue_handler([httpx.Response(status, json=error_body(code, "x"))], record=record)
    transport = make_transport(handler, retry_policy=_policy())
    with pytest.raises(exc):
        transport.request("GET", "/health")
    assert len(record) == 1  # never retried


def test_exponential_backoff_windows_without_retry_after():
    recorder = SleepRecorder()
    handler = queue_handler(
        [
            httpx.Response(503, json=error_body("policy_not_loaded", "no")),
            httpx.Response(503, json=error_body("policy_not_loaded", "no")),
            httpx.Response(200, json=evaluation_body()),
        ]
    )
    transport = make_transport(
        handler, sleep=recorder, retry_policy=_policy(base_delay=0.25, max_delay=4.0)
    )
    transport.request("GET", "/health")
    # MaxJitterRng makes uniform(0, window) == window: 0.25 * 2**0, 0.25 * 2**1.
    assert recorder.delays == [0.25, 0.5]


def test_retry_after_header_is_respected():
    recorder = SleepRecorder()
    handler = queue_handler(
        [
            httpx.Response(429, headers={"Retry-After": "2"}, json=error_body("rate", "slow")),
            httpx.Response(200, json=evaluation_body()),
        ]
    )
    transport = make_transport(handler, sleep=recorder, retry_policy=_policy())
    transport.request("GET", "/health")
    assert recorder.delays == [2.0]  # honored, not the exponential window


def test_rate_limit_exhausted_raises_rate_limit_error():
    handler = queue_handler(
        [httpx.Response(429, headers={"Retry-After": "0"}, json=error_body("rate", "slow"))]
    )
    transport = make_transport(handler, retry_policy=_policy(max_retries=1))
    with pytest.raises(VoscusRateLimitError) as excinfo:
        transport.request("GET", "/health")
    assert excinfo.value.retry_after == 0.0


def test_a_fresh_request_id_is_generated_per_attempt():
    record: list[httpx.Request] = []
    handler = queue_handler(
        [
            httpx.Response(503, json=error_body("policy_not_loaded", "no")),
            httpx.Response(503, json=error_body("policy_not_loaded", "no")),
            httpx.Response(200, json=evaluation_body()),
        ],
        record=record,
    )
    transport = make_transport(handler, retry_policy=_policy())
    transport.request("GET", "/health")
    request_ids = [r.headers.get(REQUEST_ID_HEADER) for r in record]
    assert all(rid and rid.startswith("req_") for rid in request_ids)
    assert len(set(request_ids)) == len(request_ids)  # all distinct


def test_service_unavailable_maps_when_not_policy_code():
    handler = queue_handler([httpx.Response(503, json=error_body("db_unreachable", "x"))])
    transport = make_transport(handler, retry_policy=_policy(max_retries=0))
    with pytest.raises(VoscusServiceUnavailableError):
        transport.request("GET", "/health")


def test_config_driven_transport_uses_config_retry_settings():
    # No retry_policy passed -> HttpTransport derives one from config.
    cfg = ClientConfig(api_key=API_KEY, base_url=BASE_URL, max_retries=0)
    record: list[httpx.Request] = []
    handler = queue_handler([httpx.Response(503, json=error_body("policy_not_loaded", "x"))],
                            record=record)
    transport = make_transport(handler, config=cfg)
    with pytest.raises(Exception):  # noqa: B017 - only asserting no retry happens
        transport.request("GET", "/health")
    assert len(record) == 1  # max_retries=0 -> single attempt
