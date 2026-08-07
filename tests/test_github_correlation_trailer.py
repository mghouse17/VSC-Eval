"""The governed commit-message transformation that makes content updates attributable.

A content update can only be attributed to the operation that caused it if the
commit carries a server-owned token minted before dispatch. That token rides in
the commit message as a Git trailer, which means the message GitHub stores is not
byte-for-byte what the caller sent.

The property these tests exist to protect is **invertibility**. Recovery proves
the caller's intent by stripping the trailer and hashing what remains, comparing
it to a digest persisted before dispatch. If insertion and removal disagree by
even one byte — and trailing newlines are exactly where they would — the digest
check fails and a correctly executed operation is never resolved.
"""

from __future__ import annotations

import hashlib

import pytest

from voscus.github_gateway.fingerprint import ledger_fingerprint
from voscus.github_gateway.models import (
    CONTENT_CORRELATION_TRAILER,
    MAX_COMMIT_MESSAGE_BYTES,
    CorrelationTrailerError,
    UpdateRepositoryContent,
    apply_correlation_trailer,
    canonical_commit_message,
    is_correlation_token,
    strip_correlation_trailer,
)
from voscus.github_gateway.observations import message_digest

TOKEN = "vc_" + "a1" * 32
OTHER_TOKEN = "vc_" + "b2" * 32


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _ledger_fingerprint(message: str) -> str:
    """Operation identity for one content update, varying only the message."""
    return ledger_fingerprint(UpdateRepositoryContent(
        owner="octocat", repository="hello-world", path="docs/n.md",
        branch="dev", message=message, content=b"same bytes",
    ))


# ---------------------------------------------------------------------------
# Canonicalization round trips
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("fix the parser", "fix the parser"),
        ("subject\n\nbody paragraph", "subject\n\nbody paragraph"),
        ("trailing newline\n", "trailing newline"),
        ("crlf line\r\nsecond line\r\n", "crlf line\nsecond line"),
        ("bare cr\rsecond", "bare cr\nsecond"),
        ("many blanks\n\n\n\n", "many blanks"),
        # Blank LINES go; characters on the last retained line stay.
        ("trailing spaces   \n  \n", "trailing spaces   "),
        ("trailing tab\t\n\t\n", "trailing tab\t"),
        ("subject\n\nbody   \n\n \n", "subject\n\nbody   "),
    ],
    ids=[
        "no-newline", "embedded-newlines", "trailing-lf", "crlf",
        "bare-cr", "multiple-trailing-blanks", "final-line-spaces",
        "final-line-tab", "body-spaces-then-blank-lines",
    ],
)
def test_the_transformation_is_exactly_invertible(raw, expected):
    """Canonicalize, insert, strip — and land on the identical digest.

    Every newline shape a caller might send must survive the round trip, because
    the digest is computed once before dispatch and re-derived from the provider's
    stored message long afterwards.
    """
    canonical = canonical_commit_message(raw)
    assert canonical == expected

    transformed = apply_correlation_trailer(canonical, TOKEN)
    assert transformed.splitlines()[-1] == f"{CONTENT_CORRELATION_TRAILER}: {TOKEN}"
    assert transformed.startswith(canonical)

    recovered = strip_correlation_trailer(transformed)
    assert recovered is not None
    prefix, correlation = recovered
    assert prefix == canonical
    assert correlation == TOKEN
    assert _digest(prefix) == _digest(canonical)


def test_line_endings_alone_do_not_change_operation_identity():
    """Two callers who differ only in line endings expressed one intent."""
    assert canonical_commit_message("a\r\nb") == canonical_commit_message("a\nb")
    assert canonical_commit_message("a\nb\n") == canonical_commit_message("a\nb")


def test_final_line_whitespace_is_part_of_the_message():
    """``"fix"`` and ``"fix "`` are two different requests, and stay two.

    Canonicalization removes trailing whitespace-only *lines*; it does not edit
    the last line the caller wrote. Collapsing these would make a key reuse with
    a changed message replay instead of conflict, and would leave the recovered
    message digest unable to tell the two apart.
    """
    assert canonical_commit_message("fix") == "fix"
    assert canonical_commit_message("fix ") == "fix "
    assert canonical_commit_message("fix") != canonical_commit_message("fix ")
    assert message_digest("fix") != message_digest("fix ")
    # And the difference reaches operation identity, not just the digest.
    assert _ledger_fingerprint("fix") != _ledger_fingerprint("fix ")


def test_only_whole_blank_lines_are_removed():
    """The rule is stated in lines, and behaves that way in every combination."""
    assert canonical_commit_message("a \n\n  \n\t\n") == "a "
    assert canonical_commit_message("a\n \nb ") == "a\n \nb "
    assert canonical_commit_message(" leading kept") == " leading kept"


def test_a_message_with_no_content_is_refused():
    for empty in ("", "   ", "\n\n", "\r\n", " \t \n"):
        with pytest.raises(CorrelationTrailerError):
            canonical_commit_message(empty)


def test_a_non_string_message_is_refused():
    for value in (None, 7, b"bytes", ["list"]):
        with pytest.raises(CorrelationTrailerError):
            canonical_commit_message(value)


# ---------------------------------------------------------------------------
# The reserved key
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "smuggled",
    [
        f"subject\n\n{CONTENT_CORRELATION_TRAILER}: {TOKEN}",
        "subject\n\nvoscus-operation-id: whatever",
        "subject\n\nVOSCUS-OPERATION-ID: whatever",
        "subject\n\nVoscus-Operation-Id:whatever",
        "subject\n\n  Voscus-Operation-Id : spaced",
        "subject\n\n\tVoscus-Operation-Id: tabbed",
        f"{CONTENT_CORRELATION_TRAILER}: leading",
    ],
    ids=[
        "exact", "lowercase", "uppercase", "no-space", "spaced-key",
        "tab-indented", "first-line",
    ],
)
def test_a_caller_cannot_supply_the_reserved_trailer(smuggled):
    """The key is reserved case-insensitively, including lookalikes.

    A caller who could write their own trailer line could later have an unrelated
    commit read as this operation's.
    """
    with pytest.raises(CorrelationTrailerError):
        canonical_commit_message(smuggled)


def test_a_key_that_merely_mentions_the_name_is_allowed():
    """Reservation is about trailer-shaped lines, not the words themselves."""
    canonical = canonical_commit_message(
        "subject\n\nsee Voscus-Operation-Id in the docs for why"
    )
    assert "Voscus-Operation-Id" in canonical


# ---------------------------------------------------------------------------
# Insertion
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "correlation",
    ["", "vc_", "vc_" + "a" * 63, "vc_" + "a" * 65, "vc_" + "A1" * 32,
     "xx_" + "a1" * 32, "a1" * 32, None, 42],
    ids=["empty", "prefix-only", "too-short", "too-long", "uppercase-hex",
         "wrong-prefix", "no-prefix", "none", "int"],
)
def test_insertion_refuses_a_malformed_correlation(correlation):
    with pytest.raises(CorrelationTrailerError):
        apply_correlation_trailer("subject", correlation)


def test_insertion_is_bounded():
    """A message that would exceed the cap once transformed is refused."""
    just_fits = "x" * (
        MAX_COMMIT_MESSAGE_BYTES - len(f"\n\n{CONTENT_CORRELATION_TRAILER}: {TOKEN}")
    )
    assert apply_correlation_trailer(just_fits, TOKEN)
    with pytest.raises(CorrelationTrailerError):
        apply_correlation_trailer(just_fits + "x", TOKEN)


def test_insertion_is_bounded_by_encoded_bytes_not_characters():
    """A multi-byte message must not slip past the cap on character count."""
    wide = "中" * (MAX_COMMIT_MESSAGE_BYTES // 2)
    with pytest.raises(CorrelationTrailerError):
        apply_correlation_trailer(wide, TOKEN)


# ---------------------------------------------------------------------------
# Removal is strict
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "message",
    [
        "no trailer at all",
        f"subject\n{CONTENT_CORRELATION_TRAILER}: {TOKEN}",
        f"subject\n\n\n{CONTENT_CORRELATION_TRAILER}: {TOKEN}",
        f"subject\n\n{CONTENT_CORRELATION_TRAILER}: {TOKEN}\ntrailing line",
        f"subject\n\n{CONTENT_CORRELATION_TRAILER}: not-a-token",
        f"subject\n\n{CONTENT_CORRELATION_TRAILER}: {TOKEN.upper()}",
        f"\n\n{CONTENT_CORRELATION_TRAILER}: {TOKEN}",
        f"a\n\n{CONTENT_CORRELATION_TRAILER}: {TOKEN}"
        f"\n\n{CONTENT_CORRELATION_TRAILER}: {OTHER_TOKEN}",
        None,
        42,
    ],
    ids=["absent", "no-blank-line", "two-blank-lines", "not-final-line",
         "malformed-token", "uppercase-token", "empty-prefix",
         "two-trailers", "none", "int"],
)
def test_removal_refuses_anything_this_gateway_did_not_produce(message):
    """Only the exact emitted shape reverses; everything else is not ours."""
    assert strip_correlation_trailer(message) is None


def test_removal_tolerates_provider_line_ending_normalization():
    """A provider that hands the message back with CRLF must still reverse."""
    transformed = apply_correlation_trailer("subject\n\nbody", TOKEN)
    recovered = strip_correlation_trailer(transformed.replace("\n", "\r\n"))
    assert recovered == ("subject\n\nbody", TOKEN)


def test_a_caller_message_ending_in_a_trailer_lookalike_cannot_round_trip():
    """The reservation and the strict reversal agree on what a trailer is."""
    with pytest.raises(CorrelationTrailerError):
        canonical_commit_message(f"subject\n\n{CONTENT_CORRELATION_TRAILER}: x")


def test_correlation_token_shape():
    assert is_correlation_token(TOKEN)
    assert not is_correlation_token(TOKEN.upper())
    assert not is_correlation_token("vc_" + "a" * 63)
    assert not is_correlation_token(None)
