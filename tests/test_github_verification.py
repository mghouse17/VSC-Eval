"""Tests for GitHub webhook signature verification (GitHubWebhookVerifier)."""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from voscus.connectors.github import (
    GitHubConnectorError,
    GitHubSignatureVerificationError,
    GitHubWebhookConfigurationError,
    GitHubWebhookVerifier,
    InvalidGitHubEventError,
    VerifiedGitHubEvent,
)
from voscus.connectors.github import verification

TEST_SECRET = "test-webhook-secret"


def _sign(body: bytes, secret: str = TEST_SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


@pytest.fixture(name="verifier")
def _verifier() -> GitHubWebhookVerifier:
    return GitHubWebhookVerifier(TEST_SECRET)


def _verify(verifier: GitHubWebhookVerifier, body: bytes, **overrides):
    kwargs = {
        "raw_body": body,
        "signature_header": _sign(body),
        "event_type": "push",
        "delivery_id": "delivery-1",
    }
    kwargs.update(overrides)
    return verifier.verify(**kwargs)


def test_valid_signature_returns_verified_event(verifier):
    body = json.dumps({"ref": "refs/heads/main", "forced": False}).encode()
    event = _verify(verifier, body)
    assert type(event) is VerifiedGitHubEvent
    assert event.event_type == "push"
    assert event.delivery_id == "delivery-1"
    assert event.payload == {"ref": "refs/heads/main", "forced": False}
    assert event.body_sha256 == hashlib.sha256(body).hexdigest()


def test_invalid_signature_raises(verifier):
    body = b'{"ref": "refs/heads/main"}'
    with pytest.raises(GitHubSignatureVerificationError):
        _verify(verifier, body, signature_header=_sign(body, secret="attacker-secret"))


def test_tampered_body_raises(verifier):
    original = b'{"forced": false}'
    signature = _sign(original)
    tampered = b'{"forced": true} '
    with pytest.raises(GitHubSignatureVerificationError):
        _verify(verifier, tampered, signature_header=signature)


@pytest.mark.parametrize(
    "bad_header",
    [
        None,
        "sha1=" + "a" * 64,          # wrong algorithm prefix
        "a" * 64,                     # bare hex, no prefix
        "sha256=" + "z" * 64,         # right length, not hex
        "sha256=" + "a" * 63,         # too short
        "sha256=" + "a" * 65,         # too long
        "sha256=ééé",                 # non-ASCII digest
        b"sha256=" + b"a" * 64,       # bytes, not str
        123,                          # wrong type entirely
    ],
)
def test_missing_or_malformed_signature_header_raises(verifier, bad_header):
    # Untrusted header values must all normalize to the same sanitized error —
    # never a TypeError/UnicodeEncodeError leaking from compare_digest.
    body = b'{"ref": "refs/heads/main"}'
    with pytest.raises(GitHubSignatureVerificationError):
        _verify(verifier, body, signature_header=bad_header)


def test_error_message_never_contains_secret_or_body(verifier):
    body = b'{"super-private-payload-marker": true}'
    with pytest.raises(GitHubSignatureVerificationError) as exc_info:
        _verify(verifier, body, signature_header="sha256=" + "a" * 64)
    message = str(exc_info.value)
    assert TEST_SECRET not in message
    assert "super-private-payload-marker" not in message
    assert "a" * 64 not in message  # the supplied signature is not echoed either


def test_verifier_repr_does_not_expose_secret(verifier):
    assert TEST_SECRET not in repr(verifier)
    assert repr(verifier) == "GitHubWebhookVerifier(secret=set)"


@pytest.mark.parametrize("bad_secret", ["", "   ", None])
def test_verifier_rejects_empty_secret(bad_secret):
    with pytest.raises(GitHubWebhookConfigurationError):
        GitHubWebhookVerifier(bad_secret)


def test_direct_construction_is_rejected():
    with pytest.raises(GitHubConnectorError, match="GitHubWebhookVerifier.verify"):
        VerifiedGitHubEvent(
            event_type="push",
            delivery_id="forged",
            raw_body=b"{}",
            body_sha256=hashlib.sha256(b"{}").hexdigest(),
        )


def test_payload_mutation_cannot_affect_verified_event(verifier):
    body = json.dumps({"forced": False, "repository": {"id": 1}}).encode()
    event = _verify(verifier, body)
    first = event.payload
    first["forced"] = True
    first["repository"]["id"] = 999
    # A fresh parse of the verified bytes is returned each access.
    assert event.payload == {"forced": False, "repository": {"id": 1}}


def test_non_object_json_body_raises(verifier):
    body = b"[1, 2]"
    with pytest.raises(InvalidGitHubEventError, match="JSON object"):
        _verify(verifier, body)


def test_malformed_json_body_raises_invalid_event(verifier):
    body = b'{not json, secret-body-content'
    with pytest.raises(InvalidGitHubEventError) as exc_info:
        _verify(verifier, body)
    assert "must contain valid JSON" in str(exc_info.value)
    assert "secret-body-content" not in str(exc_info.value)


def test_invalid_utf8_body_raises_invalid_event(verifier):
    body = b"\xff\xfe\x01"
    with pytest.raises(InvalidGitHubEventError, match="must contain valid JSON"):
        _verify(verifier, body)


def test_excessive_nesting_failure_is_normalized(verifier, monkeypatch):
    # Deterministic across Python versions/recursion limits: an unbalanced-JSON
    # body would hit JSONDecodeError first and prove nothing about
    # RecursionError handling — so the parser is stubbed instead.
    def raise_recursion_error(_body):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(verification.json, "loads", raise_recursion_error)
    body = b'{"valid": "shape"}'
    with pytest.raises(InvalidGitHubEventError, match="must contain valid JSON"):
        _verify(verifier, body)


def test_oversized_body_rejected_before_hashing(verifier, monkeypatch):
    # The size check must run before ANY hashing operation — both hash entry
    # points explode if invoked. No 25 MiB allocation needed: the limit is
    # lowered instead. Route-level MAX_CONTENT_LENGTH remains the real limit.
    def _fail(*_args, **_kwargs):
        raise AssertionError("hashing must not run for oversized bodies")

    monkeypatch.setattr(verification, "_MAX_WEBHOOK_BODY_BYTES", 16)
    monkeypatch.setattr(verification.hmac, "new", _fail)
    monkeypatch.setattr(verification.hashlib, "sha256", _fail)
    body = b"x" * 17
    with pytest.raises(InvalidGitHubEventError, match="maximum allowed size"):
        verifier.verify(
            raw_body=body,
            signature_header=None,
            event_type="push",
            delivery_id="delivery-1",
        )


def test_body_fingerprint_is_independent_of_delivery_id(verifier):
    # Fingerprint identity is a property of the authenticated bytes only.
    body = json.dumps({"ref": "refs/heads/main"}).encode()
    event_a = _verify(verifier, body, delivery_id="delivery-a")
    event_b = _verify(verifier, body, delivery_id="delivery-b")
    assert event_a.body_fingerprint == event_b.body_fingerprint
    assert event_a.body_fingerprint == f"github:sha256:{hashlib.sha256(body).hexdigest()}"


# ---------------------------------------------------------------------------
# VerifiedGitHubEvent immutability, repr, and metadata validation (Task 4.7)
# ---------------------------------------------------------------------------


def test_verified_event_is_immutable(verifier):
    event = _verify(verifier, b"{}")
    with pytest.raises(AttributeError, match="immutable"):
        event.event_type = "pull_request"  # type: ignore[misc]
    with pytest.raises(AttributeError, match="immutable"):
        del event.delivery_id  # type: ignore[misc]


def test_verified_event_repr_hides_body_and_exposes_metadata(verifier):
    body = json.dumps({"secret_marker": "do-not-leak"}).encode()
    event = _verify(verifier, body, delivery_id="delivery-xyz")
    text = repr(event)
    assert "delivery-xyz" in text
    assert "push" in text
    assert event.body_sha256 in text
    # The raw body content must never appear in the repr.
    assert "do-not-leak" not in text
    assert "secret_marker" not in text


def test_verify_rejects_non_bytes_body(verifier):
    with pytest.raises(InvalidGitHubEventError, match="raw_body must be bytes"):
        verifier.verify(
            raw_body="{}",  # type: ignore[arg-type]
            signature_header=_sign(b"{}"),
            event_type="push",
            delivery_id="delivery-1",
        )


@pytest.mark.parametrize(
    ("field", "value", "match"),
    [
        ("event_type", "", "event_type"),
        ("event_type", 123, "event_type"),
        ("delivery_id", "", "delivery_id"),
        ("delivery_id", "   ", "delivery_id"),
        ("delivery_id", 123, "delivery_id"),
        ("delivery_id", "x" * 257, "256 characters"),
    ],
)
def test_verify_rejects_invalid_event_metadata(verifier, field, value, match):
    """Metadata is validated AFTER a valid signature, so a real signature is used."""
    body = b"{}"
    kwargs = {
        "raw_body": body,
        "signature_header": _sign(body),
        "event_type": "push",
        "delivery_id": "delivery-1",
    }
    kwargs[field] = value
    with pytest.raises(InvalidGitHubEventError, match=match):
        verifier.verify(**kwargs)
