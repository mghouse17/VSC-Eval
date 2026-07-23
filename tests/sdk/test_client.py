"""Client construction, resource wiring, context-manager, and repr redaction."""

from __future__ import annotations

import httpx
import pytest

from tests.sdk.support import API_KEY, BASE_URL, evaluation_body, make_client
from voscus_sdk import VoscusClient
from voscus_sdk.exceptions import VoscusConfigError
from voscus_sdk.resources.approvals import Approvals
from voscus_sdk.resources.decisions import Decisions
from voscus_sdk.resources.executions import Executions


def _ok_handler(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json=evaluation_body())


def test_client_exposes_all_resource_namespaces():
    with make_client(_ok_handler) as client:
        assert isinstance(client.decisions, Decisions)
        assert isinstance(client.approvals, Approvals)
        assert isinstance(client.executions, Executions)


def test_client_is_a_context_manager_that_closes_httpx():
    client = make_client(_ok_handler)
    # White-box close check.
    inner = client._transport._client  # pylint: disable=protected-access
    assert inner.is_closed is False
    with client:
        pass
    assert inner.is_closed is True


def test_close_is_idempotent():
    client = make_client(_ok_handler)
    client.close()
    client.close()  # must not raise


def test_repr_never_contains_the_api_key():
    with make_client(_ok_handler) as client:
        assert API_KEY not in repr(client)
        assert API_KEY not in repr(client.config)
        assert BASE_URL in repr(client)


def test_missing_api_key_raises_config_error():
    with pytest.raises(VoscusConfigError):
        VoscusClient(api_key="", base_url=BASE_URL)


def test_missing_base_url_raises_config_error():
    with pytest.raises(VoscusConfigError):
        VoscusClient(api_key=API_KEY, base_url="   ")


def test_invalid_retry_knobs_raise_config_error():
    with pytest.raises(VoscusConfigError):
        VoscusClient(api_key=API_KEY, base_url=BASE_URL, max_retries=-1)
    with pytest.raises(VoscusConfigError):
        VoscusClient(api_key=API_KEY, base_url=BASE_URL, timeout=0)


def test_base_url_trailing_slash_is_normalized():
    with make_client(_ok_handler) as client:
        assert client.config.base_url == BASE_URL  # trailing slash stripped
