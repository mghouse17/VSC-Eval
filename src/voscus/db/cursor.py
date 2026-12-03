"""Opaque, signed, query-bound pagination cursors.

A cursor answers one question -- "where did the previous page stop?" -- and it
must answer it for *this* query only. Everything below follows from that.

**It is not an authorization token, and never becomes one.** No principal,
agent id, project id or credential is stored in a cursor, and a structural test
enforces that the dataclass has no such field. Ownership predicates are re-applied
from the authenticated principal on every page, so a cursor that somehow reached
the wrong caller still cannot widen what they see. The fingerprints below are
about *coherence*, not access control.

**Why it is signed, when a position hint would not need to be.** Cursors may
carry an ``as_of`` instant, which the Approval read model uses to decide whether a
record counts as pending or expired. That makes the payload semantically
authoritative: an editable ``as_of`` would let a caller render a due Approval as
pending, or a live one as expired. That is a change to domain output, not merely
a change of scroll position, so the payload carries an HMAC. Signing is
unconditional -- an optional signature is a downgrade hole, so there is no
unsigned mode to fall back to, and a deployment without a key gets a fail-closed
error rather than a weaker cursor.

**What binding buys.** The payload names the query kind, a fingerprint of the
authenticated scope, and a fingerprint of the normalized filters. Replaying a
cursor against a different query, a different scope, or a different filter set is
refused rather than silently answered from the wrong position -- which would
otherwise return a page that is neither the caller's first nor their next.

``limit`` is deliberately **excluded** from the filter fingerprint. Page size is
not a predicate: it changes how much of the ordered sequence is returned, never
which records are in it, and binding it would forbid a client from changing page
size mid-traversal for no safety gain. ``as_of`` is excluded for the same class of
reason -- it is carried *by* the cursor, so folding it into the fingerprint that
validates the cursor would make every token single-use.

**Ordering values are stored normalized.** ``sort_value`` holds the output of the
shared normalization expression, not the raw column, so the comparison a cursor
encodes and the comparison SQL performs are the same by construction rather than
by two implementations agreeing.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any, Final

__all__ = [
    "CURSOR_VERSION",
    "Cursor",
    "CursorSigningUnavailableError",
    "InvalidCursorError",
    "MAX_CURSOR_TOKEN_BYTES",
    "MIN_SIGNING_KEY_BYTES",
    "decode_cursor",
    "encode_cursor",
    "fingerprint",
    "resolve_signing_key",
]

CURSOR_VERSION: Final[int] = 1
_PREFIX: Final[str] = f"v{CURSOR_VERSION}."

# A cursor encodes two short strings and three digests. Anything materially
# larger is not a cursor this code produced, and is refused BEFORE any base64 or
# JSON work so a hostile token cannot buy decode effort.
MAX_CURSOR_TOKEN_BYTES: Final[int] = 512

# Matches the guarded-shell HMAC key requirement. A short key is refused at
# resolution rather than quietly accepted.
MIN_SIGNING_KEY_BYTES: Final[int] = 32

_FINGERPRINT_CHARS: Final[int] = 16


class InvalidCursorError(ValueError):
    """A cursor is malformed, unsigned, or bound to a different query.

    One error type for every rejection on purpose. "Bad signature", "wrong
    filters" and "not base64" are all *the caller must restart the traversal*,
    and distinguishing them over HTTP would describe the server's key state and
    the shape of other callers' queries to no useful end.
    """


class CursorSigningUnavailableError(RuntimeError):
    """No usable cursor signing key is configured.

    Deliberately NOT a subclass of :class:`InvalidCursorError`: the caller's
    request was fine and the deployment is misconfigured, so this maps to 503
    rather than 400. Routes surface it only on cursor-mode requests, leaving
    legacy offset pagination operational.
    """


def resolve_signing_key(configured: object) -> bytes:
    """Validate a configured signing secret into key material.

    Fails closed on absent, non-string, and too-short values -- the same rubric
    the guarded-shell HMAC key already applies, and the reason a deployment
    cannot accidentally paginate with a two-character key.
    """
    if not isinstance(configured, str) or not configured.strip():
        raise CursorSigningUnavailableError("no cursor signing key is configured")
    material = configured.strip().encode("utf-8")
    if len(material) < MIN_SIGNING_KEY_BYTES:
        raise CursorSigningUnavailableError(
            f"the cursor signing key must be at least {MIN_SIGNING_KEY_BYTES} bytes"
        )
    return material


def fingerprint(payload: Any) -> str:
    """A short, stable digest of a normalized value.

    Canonical JSON with sorted keys, so two callers that supply the same filters
    in a different order produce the same fingerprint -- key order is not part of
    a query's identity, and treating it as such would reject a perfectly valid
    continuation.

    Truncated: this detects mismatch between *honest* queries, and the HMAC is
    what makes forgery uninteresting. Full width would only lengthen the token.
    """
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:_FINGERPRINT_CHARS]


@dataclass(frozen=True, slots=True)
class Cursor:
    """One page boundary, bound to the query that produced it.

    Every field is either a position (``sort_value``, ``tiebreak_id``), a binding
    (``query_kind``, ``scope_fingerprint``, ``filter_fingerprint``), or the pinned
    evaluation instant (``as_of``). **There is deliberately no principal,
    credential, or raw scope value here** -- see the module docstring.
    """

    query_kind: str
    scope_fingerprint: str
    filter_fingerprint: str
    sort_value: str
    tiebreak_id: str
    as_of: str | None = None


def _payload_of(cursor: Cursor) -> dict[str, Any]:
    """The signed body. Short keys keep the token inside its size cap."""
    payload: dict[str, Any] = {
        "v": CURSOR_VERSION,
        "k": cursor.query_kind,
        "s": cursor.scope_fingerprint,
        "f": cursor.filter_fingerprint,
        "t": cursor.sort_value,
        "i": cursor.tiebreak_id,
    }
    # Omitted rather than sent as null, so a cursor without a pinned instant and
    # one that never had one are byte-identical.
    if cursor.as_of is not None:
        payload["a"] = cursor.as_of
    return payload


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def _key_id(key: bytes) -> str:
    """A short, non-reversible label for the key that signed a cursor.

    Present so a rotation produces a token that is *recognisably* from another
    key rather than merely failing verification. It is inside the signed payload,
    so it cannot be used to probe key state before verification succeeds.
    """
    return hashlib.sha256(b"voscus.cursor.kid" + key).hexdigest()[:8]


def encode_cursor(cursor: Cursor, *, key: bytes) -> str:
    """Serialize and sign a cursor into its wire token."""
    payload = _payload_of(cursor)
    payload["d"] = _key_id(key)
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = hmac.new(key, raw, hashlib.sha256).digest()
    token = f"{_PREFIX}{_b64encode(raw)}.{_b64encode(signature)}"
    if len(token.encode("ascii")) > MAX_CURSOR_TOKEN_BYTES:
        # Not reachable with the field widths this module produces; asserted
        # rather than assumed, because a token that exceeds the limit would be
        # rejected by our own decoder on the very next request.
        raise InvalidCursorError("the encoded cursor exceeds the token size limit")
    return token


def _verified_payload(token: str, *, key: bytes) -> dict[str, Any]:
    """Size, structure, signature, then JSON -- in that order.

    Nothing is parsed as JSON before its signature verifies, so a hostile
    payload never reaches the decoder, and the size cap is applied before any
    base64 work at all.
    """
    if not isinstance(token, str):
        raise InvalidCursorError("cursor must be a string")
    if len(token.encode("utf-8", errors="ignore")) > MAX_CURSOR_TOKEN_BYTES:
        raise InvalidCursorError("cursor exceeds the token size limit")
    if not token.startswith(_PREFIX):
        # Covers an unknown/absent version and the pre-Chunk-C bare token alike.
        raise InvalidCursorError("cursor version is not supported")

    body, separator, signature_part = token[len(_PREFIX):].partition(".")
    if not separator or not body or not signature_part:
        raise InvalidCursorError("cursor is malformed")
    try:
        raw = _b64decode(body)
        signature = _b64decode(signature_part)
    except (binascii.Error, ValueError) as exc:
        raise InvalidCursorError("cursor is malformed") from exc

    if not hmac.compare_digest(hmac.new(key, raw, hashlib.sha256).digest(), signature):
        raise InvalidCursorError("cursor signature is invalid")

    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidCursorError("cursor is malformed") from exc
    if not isinstance(payload, dict) or payload.get("v") != CURSOR_VERSION:
        raise InvalidCursorError("cursor version is not supported")
    return payload


def decode_cursor(
    token: str,
    *,
    key: bytes,
    query_kind: str,
    scope_fingerprint: str,
    filter_fingerprint: str,
) -> Cursor:
    """Verify a token and return its cursor, or raise :class:`InvalidCursorError`.

    The bindings are checked *after* the signature, so a mismatch reported here
    always describes a token this deployment genuinely issued.
    """
    payload = _verified_payload(token, key=key)
    for field, expected_value in (
        ("k", query_kind), ("s", scope_fingerprint), ("f", filter_fingerprint),
    ):
        if payload.get(field) != expected_value:
            raise InvalidCursorError("cursor does not match this query")

    sort_value, tiebreak_id, as_of = payload.get("t"), payload.get("i"), payload.get("a")
    if not isinstance(sort_value, str) or not isinstance(tiebreak_id, str):
        raise InvalidCursorError("cursor is malformed")
    if as_of is not None and not isinstance(as_of, str):
        raise InvalidCursorError("cursor is malformed")
    return Cursor(
        query_kind=query_kind,
        scope_fingerprint=scope_fingerprint,
        filter_fingerprint=filter_fingerprint,
        sort_value=sort_value,
        tiebreak_id=tiebreak_id,
        as_of=as_of,
    )
