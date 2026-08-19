"""The SDK's half of the control-plane outage contract (docs/outage-behavior.md).

When Voscus cannot give an authoritative answer, the SDK must raise a typed
failure and nothing else. It must never fabricate a result, degrade a broken
answer into an empty one, invoke a fallback, or retry a mutation under a fresh
idempotency key.

Every fake here is an ``httpx.MockTransport`` handler, so no socket is opened.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from tests.sdk.support import (
    API_KEY,
    BASE_URL,
    approval_body,
    error_body,
    execution_body,
    make_client,
    make_executions,
)
from voscus_sdk import (
    CreatePullRequest,
    FilesystemWrite,
    GitStage,
    ShellRun,
    VoscusClient,
    VoscusConnectionError,
    VoscusInvalidResponseError,
    VoscusOperatorClient,
    VoscusServiceUnavailableError,
    VoscusTimeoutError,
    VoscusValidationError,
)
from voscus_sdk.interceptors.idempotency import IDEMPOTENCY_KEY_HEADER
from voscus_sdk.resources.base import Resource

_UNAVAILABLE_STATUSES = (502, 503, 504)


# ---------------------------------------------------------------------------
# The mutation surfaces a contained agent actually uses
# ---------------------------------------------------------------------------


def _filesystem(client: VoscusClient) -> Any:
    return client.filesystem.execute(
        FilesystemWrite(path="outage.txt", content=b"x"),
        idempotency_key="outage-fs-1",
    )


def _shell(client: VoscusClient) -> Any:
    return client.shell.execute(
        ShellRun(executable="/usr/local/bin/python3.12", arguments=("outage.py",)),
        idempotency_key="outage-shell-1",
    )


def _git(client: VoscusClient) -> Any:
    return client.git.execute(
        GitStage(paths=("outage.txt",)), idempotency_key="outage-git-1"
    )


def _github(client: VoscusClient) -> Any:
    return client.github.execute(
        CreatePullRequest(
            owner="owner", repository="repository", title="t", head="h", base="main",
        ),
        idempotency_key="outage-github-1",
    )


def _report_started(client: VoscusClient) -> Any:
    return client.executions.report_started(
        action_id="act_1", decision_id="dec_1", executor_type="connector",
        executor_id="gh1", idempotency_key="outage-exec-1",
    )


_MUTATIONS = {
    "filesystem": _filesystem,
    "shell": _shell,
    "git": _git,
    "github": _github,
    "report_started": _report_started,
}


def _mutate(client: VoscusClient, name: str) -> Any:
    return _MUTATIONS[name](client)


_SURFACES = sorted(_MUTATIONS)


# ---------------------------------------------------------------------------
# 1. Transport failures are typed, never inferred as success
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("surface", _SURFACES)
def test_connection_failure_raises_the_typed_transport_error(surface):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("name or service not known", request=request)

    with make_client(handler, max_retries=0) as client:
        with pytest.raises(VoscusConnectionError):
            _mutate(client, surface)


@pytest.mark.parametrize("surface", _SURFACES)
def test_timeout_raises_the_typed_timeout_error(surface):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    with make_client(handler, max_retries=0) as client:
        with pytest.raises(VoscusTimeoutError):
            _mutate(client, surface)


@pytest.mark.parametrize("surface", _SURFACES)
@pytest.mark.parametrize("status", _UNAVAILABLE_STATUSES)
def test_unavailable_status_raises_the_typed_service_unavailable_error(surface, status):
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json=error_body("unavailable", "backend is down"))

    with make_client(handler, max_retries=0) as client:
        with pytest.raises(VoscusServiceUnavailableError) as excinfo:
            _mutate(client, surface)
    assert excinfo.value.status_code == status


def test_a_bodyless_gateway_error_still_classifies():
    """nginx answers 502 with HTML, not our envelope. It must still be typed."""
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            502, content=b"<html><body>502 Bad Gateway</body></html>",
            headers={"content-type": "text/html"},
        )

    with make_client(handler, max_retries=0) as client:
        with pytest.raises(VoscusServiceUnavailableError):
            _filesystem(client)


# ---------------------------------------------------------------------------
# 2. Malformed responses are their own condition
# ---------------------------------------------------------------------------


def test_undecodable_success_body_raises_invalid_response():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, content=b"{not json at all",
            headers={"content-type": "application/json"},
        )

    with make_client(handler, max_retries=0) as client:
        with pytest.raises(VoscusInvalidResponseError):
            _filesystem(client)


def test_valid_json_of_the_wrong_shape_raises_invalid_response():
    """Decodable, but not the object the model claims to be."""
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=["not", "an", "object"])

    with make_client(handler, max_retries=0) as client:
        with pytest.raises(VoscusInvalidResponseError):
            _filesystem(client)


def test_malformed_approval_list_envelope_raises_instead_of_returning_empty():
    """An empty list is indistinguishable from "nothing pending" — never infer it."""
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"approvals": "not-a-list"})

    with make_client(handler, max_retries=0) as client:
        with pytest.raises(VoscusInvalidResponseError):
            client.approvals.list()


def test_missing_approval_envelope_key_raises_instead_of_returning_empty():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"unexpected": []})

    with make_client(handler, max_retries=0) as client:
        with pytest.raises(VoscusInvalidResponseError):
            client.approvals.list()


def test_malformed_recovery_list_envelope_raises_instead_of_returning_empty():
    """Recovery listing is on the OPERATOR client, and had the same silent [] bug."""
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"operations": {"not": "a list"}})

    with VoscusOperatorClient(
        operator_key="operator-secret", base_url=BASE_URL,
        transport=httpx.MockTransport(handler), max_retries=0,
    ) as client:
        with pytest.raises(VoscusInvalidResponseError):
            client.recovery.list()


def test_a_well_formed_empty_list_is_still_an_ordinary_result():
    """The fail-closed change must not turn a genuine empty result into an error."""
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"approvals": []})

    with make_client(handler, max_retries=0) as client:
        assert client.approvals.list() == []


def test_request_side_validation_is_not_an_outage():
    """VoscusValidationError stays reserved for the caller's own mistakes.

    A local, pre-flight rejection must never be reclassified as a bad response —
    the two mean opposite things about who is at fault.
    """
    calls: list[int] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(200, json=approval_body())

    with make_client(handler, max_retries=0) as client:
        with pytest.raises(VoscusValidationError) as excinfo:
            client.start_session(agent_name="")
    assert not isinstance(excinfo.value, VoscusInvalidResponseError)
    assert calls == [], "a locally invalid request reached the network"


def test_an_authoritative_400_is_not_an_invalid_response():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            400, json=error_body("invalid_request", "operation is not supported")
        )

    with make_client(handler, max_retries=0) as client:
        with pytest.raises(VoscusValidationError) as excinfo:
            _filesystem(client)
    assert not isinstance(excinfo.value, VoscusInvalidResponseError)
    assert excinfo.value.code == "invalid_request"


# ---------------------------------------------------------------------------
# 3. Retries are bounded and same-key
# ---------------------------------------------------------------------------


def test_every_retry_attempt_reuses_the_identical_idempotency_key():
    keys: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        keys.append(request.headers.get(IDEMPOTENCY_KEY_HEADER))
        return httpx.Response(503, json=error_body("unavailable", "down"))

    client = VoscusClient(
        api_key=API_KEY, base_url=BASE_URL,
        transport=httpx.MockTransport(handler), max_retries=3,
    )
    with client:
        with pytest.raises(VoscusServiceUnavailableError):
            _filesystem(client)

    assert len(keys) == 4, "one initial attempt plus max_retries"
    assert keys == ["outage-fs-1"] * 4, "a retry minted a new key"


def test_retry_exhaustion_raises_rather_than_returning_a_result():
    attempts: list[int] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        attempts.append(1)
        return httpx.Response(504, json=error_body("unavailable", "gateway timeout"))

    client = VoscusClient(
        api_key=API_KEY, base_url=BASE_URL,
        transport=httpx.MockTransport(handler), max_retries=2,
    )
    with client:
        with pytest.raises(VoscusServiceUnavailableError):
            _filesystem(client)
    assert len(attempts) == 3


def test_zero_retries_makes_exactly_one_attempt():
    attempts: list[int] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        attempts.append(1)
        return httpx.Response(503, json=error_body("unavailable", "down"))

    with make_client(handler, max_retries=0) as client:
        with pytest.raises(VoscusServiceUnavailableError):
            _filesystem(client)
    assert len(attempts) == 1


def test_a_mutation_without_an_idempotency_key_is_never_retried():
    """The retry policy's mutation gate, proven at the transport seam."""
    attempts: list[int] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        attempts.append(1)
        return httpx.Response(503, json=error_body("unavailable", "down"))

    transport = make_executions(handler)._transport  # pylint: disable=protected-access
    with pytest.raises(VoscusServiceUnavailableError):
        transport.request("POST", "/filesystem/operations", json={}, idempotency_key=None)
    assert len(attempts) == 1


def test_success_deserialization_is_never_reached_after_exhaustion(monkeypatch):
    """A failed call must not touch the success-parsing path at all."""
    parsed: list[int] = []

    def _spy(self, response, parser):  # pylint: disable=unused-argument
        parsed.append(1)
        raise AssertionError("response parsing ran after an outage")

    monkeypatch.setattr(Resource, "_parse", _spy)

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json=error_body("unavailable", "down"))

    with make_client(handler, max_retries=0) as client:
        with pytest.raises(VoscusServiceUnavailableError):
            _filesystem(client)
    assert parsed == [], "the success-parsing seam was entered for a failed call"


# ---------------------------------------------------------------------------
# 4. No fallback, and no normalization of the unknown
# ---------------------------------------------------------------------------


def test_no_fallback_callback_or_local_executor_is_invoked():
    """The SDK has no fallback seam; an outage ends the call, full stop."""
    fallback: list[str] = []

    class _Tripwire:
        def __getattr__(self, name: str):
            fallback.append(name)
            raise AssertionError(f"fallback seam {name!r} was invoked")

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    with make_client(handler, max_retries=0) as client:
        client.local_executor = _Tripwire()  # type: ignore[attr-defined]
        with pytest.raises(VoscusConnectionError):
            _filesystem(client)
    assert fallback == []


@pytest.mark.parametrize("status", [400, 404, 409, 422])
def test_unknown_client_errors_are_not_retried(status):
    attempts: list[int] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        attempts.append(1)
        return httpx.Response(
            status, json=error_body("invalid_request", "operation is not supported")
        )

    client = VoscusClient(
        api_key=API_KEY, base_url=BASE_URL,
        transport=httpx.MockTransport(handler), max_retries=3,
    )
    with client:
        with pytest.raises(Exception):  # noqa: PT011 - typed per status
            _filesystem(client)
    assert len(attempts) == 1, "a 4xx was retried"


def test_an_unknown_operation_is_transmitted_verbatim_not_normalized():
    """The SDK must not map an unrecognized operation onto a known one."""
    sent: dict[str, Any] = {}

    class _RawOperation:
        """Duck-types the FilesystemRequest protocol; carries an unknown verb."""

        def to_payload(self) -> dict[str, Any]:
            return {
                "operation": "future_unrecognized_mutation",
                "path": "outage-unknown-op-probe",
            }

    def handler(request: httpx.Request) -> httpx.Response:
        request.read()
        sent.update(httpx.Response(200, content=request.content).json())
        return httpx.Response(
            400, json=error_body("invalid_request", "operation is not supported")
        )

    with make_client(handler, max_retries=0) as client:
        with pytest.raises(VoscusValidationError):
            client.filesystem.execute(
                _RawOperation(), idempotency_key="outage-unknown-1",
            )
    assert sent["operation"] == "future_unrecognized_mutation"
    assert sent["path"] == "outage-unknown-op-probe"


def test_an_outage_never_yields_an_allow_warn_or_approval():
    """No outage path may produce a result object at all."""
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    with make_client(handler, max_retries=0) as client:
        for surface in _SURFACES:
            outcome: Any = "not-set"
            with pytest.raises(VoscusConnectionError):
                outcome = _mutate(client, surface)
            assert outcome == "not-set", f"{surface} produced a value during an outage"


def test_execution_reporting_does_not_fabricate_a_started_execution():
    """report_started must not return an EXECUTING record it never confirmed."""
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/executions"):
            return httpx.Response(201, json=execution_body(status="pending"))
        raise httpx.ConnectError("refused mid-workflow", request=request)

    with make_client(handler, max_retries=0) as client:
        with pytest.raises(VoscusConnectionError):
            _report_started(client)
