"""Credential isolation + structural rejections (the gateway's security boundary)."""

from __future__ import annotations

import pytest

from voscus.config import Config
from voscus.github_gateway import (
    CreatePullRequest,
    GitHubCredential,
    GitHubGatewayConfig,
)
from voscus.github_gateway.errors import (
    CapabilityUnavailableError,
    GitHubUpstreamError,
    InvalidRepositoryError,
    RepositoryNotAllowedError,
)
from tests.github_gateway_support import (
    ACTOR,
    FakeTransport,
    TEST_TOKEN,
    audit_metadata_blob,
    make_gateway,
    new_conn,
    pr_json,
)

_O, _R = "octocat", "hello-world"


# --- typed API gives agents no way to supply credentials or URLs -------------

def test_requests_have_no_header_url_or_method_fields():
    request = CreatePullRequest(owner=_O, repository=_R, title="t", head="h", base="b")
    for forbidden in ("headers", "url", "method", "authorization", "token"):
        assert not hasattr(request, forbidden)
    with pytest.raises(TypeError):
        CreatePullRequest(owner=_O, repository=_R, title="t", head="h", base="b",
                          headers={"Authorization": "Bearer x"})  # type: ignore[call-arg]


def test_credential_is_redacted_and_isolated():
    cred = GitHubCredential.for_test()
    assert TEST_TOKEN not in repr(cred) and TEST_TOKEN not in str(cred)
    assert "<redacted>" in repr(cred)
    assert cred.authorization_header() == f"Bearer {TEST_TOKEN}"  # only materialization


def test_token_absent_from_audit_result_and_exceptions():
    conn = new_conn()
    transport = FakeTransport().route("POST", "/pulls", 201, pr_json(number=1, base="dev"))
    result = make_gateway(conn, transport).execute(
        CreatePullRequest(owner=_O, repository=_R, title="t", head="feat", base="dev"),
        actor=ACTOR, idempotency_key="k")
    conn.commit()
    assert TEST_TOKEN not in audit_metadata_blob(conn)
    assert TEST_TOKEN not in str(result.to_dict())
    # a GitHub upstream error must not carry the token
    conn2 = new_conn()
    err_transport = FakeTransport().route("POST", "/pulls", 500, {"message": "Server Error"})
    with pytest.raises(GitHubUpstreamError) as excinfo:
        make_gateway(conn2, err_transport).execute(
            CreatePullRequest(owner=_O, repository=_R, title="t", head="feat", base="dev"),
            actor=ACTOR, idempotency_key="k2")
    assert TEST_TOKEN not in str(excinfo.value) and TEST_TOKEN not in repr(excinfo.value)


# --- repository allowlist + malformed identity -------------------------------

def test_malformed_repository_rejected():
    conn = new_conn()
    transport = FakeTransport()
    with pytest.raises(InvalidRepositoryError):
        make_gateway(conn, transport).execute(
            CreatePullRequest(owner="../evil", repository="x", title="t", head="h", base="b"),
            actor=ACTOR, idempotency_key="k")


def test_non_allowlisted_repository_rejected():
    conn = new_conn()
    transport = FakeTransport()
    with pytest.raises(RepositoryNotAllowedError):
        make_gateway(conn, transport).execute(
            CreatePullRequest(owner="someone", repository="other-repo", title="t", head="h", base="b"),
            actor=ACTOR, idempotency_key="k")


# --- fail-closed configuration ------------------------------------------------

def test_credential_from_config_fails_closed_without_token(monkeypatch):
    monkeypatch.setattr(Config, "VOSCUS_GITHUB_TOKEN", None, raising=False)
    with pytest.raises(CapabilityUnavailableError):
        GitHubCredential.from_config(Config)


def test_config_fails_closed_without_allowlist(monkeypatch):
    monkeypatch.setattr(Config, "VOSCUS_GITHUB_ALLOWED_REPOSITORIES", "", raising=False)
    with pytest.raises(CapabilityUnavailableError):
        GitHubGatewayConfig.from_config(Config)


def test_config_rejects_non_https_api_base():
    with pytest.raises(CapabilityUnavailableError):
        GitHubGatewayConfig.for_test(api_base="http://api.github.com")


def test_idempotency_key_required():
    conn = new_conn()
    from voscus.github_gateway.errors import GitHubGatewayError  # noqa: PLC0415
    with pytest.raises(GitHubGatewayError):
        make_gateway(conn, FakeTransport()).execute(
            CreatePullRequest(owner=_O, repository=_R, title="t", head="h", base="b"),
            actor=ACTOR, idempotency_key="")
