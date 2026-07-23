"""Idempotency: mutation retry gating, key reuse across retries, key format."""

from __future__ import annotations

import re
import uuid

import httpx
import pytest

from tests.sdk.support import (
    MaxJitterRng,
    error_body,
    evaluation_body,
    make_transport,
    queue_handler,
)
from voscus_sdk.exceptions import VoscusServiceUnavailableError
from voscus_sdk.identifiers import generate_idempotency_key, generate_request_id
from voscus_sdk.interceptors.idempotency import IDEMPOTENCY_KEY_HEADER
from voscus_sdk.interceptors.request_id import REQUEST_ID_HEADER
from voscus_sdk.transport.retries import RetryPolicy


def _policy(**kwargs):
    defaults = {"max_retries": 2, "base_delay": 0.01, "max_delay": 0.02, "rng": MaxJitterRng()}
    defaults.update(kwargs)
    return RetryPolicy(**defaults)


def test_post_with_idempotency_key_is_retried():
    record: list[httpx.Request] = []
    handler = queue_handler(
        [
            httpx.Response(503, json=error_body("policy_not_loaded", "no")),
            httpx.Response(200, json=evaluation_body()),
        ],
        record=record,
    )
    transport = make_transport(handler, retry_policy=_policy())
    response = transport.request(
        "POST", "/decisions", json={"action": {}}, idempotency_key="idem_fixed"
    )
    assert response.status_code == 200
    assert len(record) == 2  # retried


def test_post_without_idempotency_key_is_not_retried():
    record: list[httpx.Request] = []
    handler = queue_handler(
        [httpx.Response(503, json=error_body("upstream_unavailable", "no"))], record=record
    )
    transport = make_transport(handler, retry_policy=_policy())
    with pytest.raises(VoscusServiceUnavailableError):
        transport.request("POST", "/decisions", json={"action": {}})
    assert len(record) == 1  # mutation without idempotency key -> single attempt


def test_same_idempotency_key_reused_across_retries():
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
    transport.request(
        "POST", "/decisions", json={"action": {}}, idempotency_key="idem_stable"
    )
    keys = [r.headers.get(IDEMPOTENCY_KEY_HEADER) for r in record]
    assert keys == ["idem_stable", "idem_stable", "idem_stable"]


def test_request_ids_are_unique_while_idempotency_key_is_stable():
    record: list[httpx.Request] = []
    handler = queue_handler(
        [
            httpx.Response(503, json=error_body("policy_not_loaded", "no")),
            httpx.Response(200, json=evaluation_body()),
        ],
        record=record,
    )
    transport = make_transport(handler, retry_policy=_policy())
    transport.request("POST", "/decisions", json={"action": {}}, idempotency_key="idem_stable")
    request_ids = [r.headers.get(REQUEST_ID_HEADER) for r in record]
    idem_keys = [r.headers.get(IDEMPOTENCY_KEY_HEADER) for r in record]
    assert len(set(request_ids)) == 2  # distinct per attempt
    assert set(idem_keys) == {"idem_stable"}  # same across attempts


def test_get_requests_carry_no_idempotency_header():
    record: list[httpx.Request] = []
    handler = queue_handler([httpx.Response(200, json=evaluation_body())], record=record)
    transport = make_transport(handler, retry_policy=_policy())
    transport.request("GET", "/health")
    assert IDEMPOTENCY_KEY_HEADER not in record[0].headers


def test_generated_idempotency_key_format():
    key = generate_idempotency_key()
    assert key.startswith("idem_")
    assert uuid.UUID(key[len("idem_"):]).version == 7


def test_generated_request_id_format():
    rid = generate_request_id()
    assert re.fullmatch(r"req_[0-9a-f-]{36}", rid)
    assert uuid.UUID(rid[len("req_"):]).version == 7


def test_generated_ids_are_unique():
    keys = {generate_idempotency_key() for _ in range(200)}
    assert len(keys) == 200
