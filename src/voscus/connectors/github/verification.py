"""GitHub webhook signature verification for Voscus Core.

GitHubWebhookVerifier verifies X-Hub-Signature-256 over the exact raw request
bytes and produces VerifiedGitHubEvent — the capability that unlocks
authoritative connector observations in GitHubConnector.evaluate_verified().

This boundary is misuse-resistant, not cryptographically non-forgeable against
arbitrary code executing inside the same Python process. The real security
boundary is the authenticated ingress layer and trusted configuration.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import string
from typing import Any

from voscus.connectors.github.types import (
    GitHubConnectorError,
    GitHubSignatureVerificationError,
    GitHubWebhookConfigurationError,
    InvalidGitHubEventError,
)

# Module-private: only GitHubWebhookVerifier.verify() may construct events.
_CONSTRUCTION_TOKEN = object()

_SIGNATURE_PREFIX = "sha256="
_DIGEST_HEX_LENGTH = 64
_MAX_DELIVERY_ID_LENGTH = 256

# Voscus defense-in-depth webhook body limit. The configurable ingress limit
# (MAX_CONTENT_LENGTH) remains the authoritative application boundary.
_MAX_WEBHOOK_BODY_BYTES = 25 * 1024 * 1024

_SIGNATURE_FAILURE_MESSAGE = "GitHub webhook signature verification failed"
_INVALID_JSON_MESSAGE = "GitHub webhook body must contain valid JSON"


class VerifiedGitHubEvent:
    """GitHub webhook event bound to cryptographically verified raw bytes.

    Created ONLY by GitHubWebhookVerifier.verify(); direct construction raises.
    Misuse-resistant, not non-forgeable against arbitrary in-process code — the
    real boundary is the authenticated ingress layer and trusted configuration.

    The body is cryptographically authenticated. event_type and delivery_id are
    transport metadata captured alongside the verified body but NOT covered by
    GitHub's body signature; header integrity depends on the TLS-protected
    ingress path. Normalization performs best-effort event-type compatibility
    validation — it does not cryptographically authenticate X-GitHub-Event.

    Signature verification proves body authenticity, not freshness or
    uniqueness. Replay mitigation belongs to the future webhook route and must
    combine body_fingerprint (verified-body digest), delivery ID, receipt time,
    and a bounded deduplication window, scoped per webhook configuration — the
    unsigned delivery_id must never be the sole uniqueness mechanism, and the
    digest alone cannot prove freshness.
    """

    __slots__ = ("event_type", "delivery_id", "raw_body", "body_sha256")

    def __init__(
        self,
        *,
        event_type: str,
        delivery_id: str,
        raw_body: bytes,
        body_sha256: str,
        _token: object = None,
    ) -> None:
        if _token is not _CONSTRUCTION_TOKEN:
            raise GitHubConnectorError(
                "VerifiedGitHubEvent must be created by GitHubWebhookVerifier.verify()"
            )
        object.__setattr__(self, "event_type", event_type)
        object.__setattr__(self, "delivery_id", delivery_id)
        object.__setattr__(self, "raw_body", raw_body)
        object.__setattr__(self, "body_sha256", body_sha256)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("VerifiedGitHubEvent is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("VerifiedGitHubEvent is immutable")

    def __repr__(self) -> str:
        return (
            f"VerifiedGitHubEvent(event_type={self.event_type!r}, "
            f"delivery_id={self.delivery_id!r}, body_sha256={self.body_sha256!r})"
        )

    @property
    def payload(self) -> dict[str, Any]:
        """Parse the verified raw bytes fresh on every access.

        Callers can never substitute or mutate the source the normalizer
        consumes — mutating a returned dict has no effect on later accesses.
        """
        return json.loads(self.raw_body)

    @property
    def body_fingerprint(self) -> str:
        """Namespaced digest of the authenticated bytes — the replay-strategy anchor."""
        return f"github:sha256:{self.body_sha256}"


class GitHubWebhookVerifier:
    """Verifies X-Hub-Signature-256 with a secret bound at construction.

    Constructed at the application composition root from validated app config:
    GitHubWebhookVerifier(app.config["VOSCUS_GITHUB_WEBHOOK_SECRET"]).
    The verifier never reads the environment itself, and the secret is never
    exposed via repr, logs, or exceptions.

    The body-size check here is defense in depth only — the HTTP route must
    enforce MAX_CONTENT_LENGTH at ingress; this check cannot replace it.
    """

    def __init__(self, secret: str) -> None:
        if not isinstance(secret, str) or not secret.strip():
            raise GitHubWebhookConfigurationError(
                "GitHub webhook secret must be a non-empty string "
                "(configure VOSCUS_GITHUB_WEBHOOK_SECRET)"
            )
        self._secret = secret

    def __repr__(self) -> str:
        return "GitHubWebhookVerifier(secret=set)"

    def verify(
        self,
        *,
        raw_body: bytes,
        signature_header: Any,
        event_type: str,
        delivery_id: str,
    ) -> VerifiedGitHubEvent:
        """Verify X-Hub-Signature-256 over the exact raw request bytes.

        Raises GitHubSignatureVerificationError for any missing, malformed, or
        mismatched signature (one sanitized message — never the secret, the
        supplied signature, or the body). Raises InvalidGitHubEventError for
        oversized or non-JSON-object bodies and invalid event metadata.
        """
        if not isinstance(raw_body, bytes):
            raise InvalidGitHubEventError("raw_body must be bytes")
        # Defense in depth: rejected BEFORE any hashing or parsing.
        if len(raw_body) > _MAX_WEBHOOK_BODY_BYTES:
            raise InvalidGitHubEventError(
                "GitHub webhook body exceeds the maximum allowed size"
            )

        provided_digest = self._validated_digest(signature_header)
        expected_digest = hmac.new(
            self._secret.encode("utf-8"), raw_body, hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(provided_digest.lower(), expected_digest):
            raise GitHubSignatureVerificationError(_SIGNATURE_FAILURE_MESSAGE)

        if not isinstance(event_type, str) or not event_type.strip():
            raise InvalidGitHubEventError("event_type must be a non-empty string")
        if not isinstance(delivery_id, str):
            raise InvalidGitHubEventError("delivery_id must be a non-empty string")
        delivery_id = delivery_id.strip()
        if not delivery_id:
            raise InvalidGitHubEventError("delivery_id must be a non-empty string")
        if len(delivery_id) > _MAX_DELIVERY_ID_LENGTH:
            raise InvalidGitHubEventError(
                f"delivery_id must be <= {_MAX_DELIVERY_ID_LENGTH} characters"
            )

        # Normalize malformed-JSON, invalid byte-encoding, and excessive-nesting
        # failures without leaking the body. MemoryError is deliberately NOT caught.
        try:
            payload = json.loads(raw_body)
        except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
            raise InvalidGitHubEventError(_INVALID_JSON_MESSAGE) from exc
        if not isinstance(payload, dict):
            raise InvalidGitHubEventError(
                "GitHub webhook body must be a JSON object"
            )

        return VerifiedGitHubEvent(
            event_type=event_type,
            delivery_id=delivery_id,
            raw_body=raw_body,
            body_sha256=hashlib.sha256(raw_body).hexdigest(),
            _token=_CONSTRUCTION_TOKEN,
        )

    @staticmethod
    def _validated_digest(signature_header: Any) -> str:
        """Strictly validate the untrusted signature header before comparison.

        Malformed values (wrong type, wrong prefix, non-ASCII, non-hex, wrong
        length) must never escape as unexpected exceptions from compare_digest.
        """
        if not isinstance(signature_header, str):
            raise GitHubSignatureVerificationError(_SIGNATURE_FAILURE_MESSAGE)
        if not signature_header.startswith(_SIGNATURE_PREFIX):
            raise GitHubSignatureVerificationError(_SIGNATURE_FAILURE_MESSAGE)
        provided_digest = signature_header[len(_SIGNATURE_PREFIX):]
        try:
            provided_digest.encode("ascii")
        except UnicodeEncodeError as exc:
            raise GitHubSignatureVerificationError(_SIGNATURE_FAILURE_MESSAGE) from exc
        if len(provided_digest) != _DIGEST_HEX_LENGTH or any(
            char not in string.hexdigits for char in provided_digest
        ):
            raise GitHubSignatureVerificationError(_SIGNATURE_FAILURE_MESSAGE)
        return provided_digest
