"""The correlated-commit proof for ``github.update_repository_content``.

Content update is the one non-workflow operation that can be *attributed* rather
than merely observed. The commit it produces carries a server-owned token minted
before dispatch, so a lost response can be resolved by reading GitHub and finding
the one commit that could only have come from this request.

Two responsibilities, deliberately separated because GitHub separates them: the
**list** endpoint locates a candidate by its trailer and carries no ``files`` at
all, and the **detail** endpoint supplies every structural and content proof. A
fake that served detail objects from the list endpoint once made a broken
implementation look green, so the fixtures below keep the two shapes apart and
one test asserts the difference directly.

Every negative removes exactly one leg of the proof and requires the verifier to
fall silent. That is the whole distinction being defended: a byte-identical file
proves someone wrote those bytes, not that Voscus did.
"""

from __future__ import annotations

import base64
import hashlib
from datetime import UTC, datetime
from urllib.parse import urlparse

import pytest

from tests.github_gateway_support import FakeTransport, make_config
from voscus.github_gateway.auth import GitHubCredential
from voscus.github_gateway.client import GitHubClient
from voscus.github_gateway.recovery import GitHubEvidenceVerifier

NOW = datetime(2026, 8, 1, 12, 0, tzinfo=UTC)
REPOSITORY = "octocat/hello-world"

CONTENT = b"attributed bytes\n"
CALLER_MESSAGE = "publish the notes"
CORRELATION = "vc_" + "9f" * 32
COMMIT_SHA = "c" * 40
OTHER_SHA = "a" * 40
PARENT_SHA = "e" * 40
PARENT_BLOB = "b" * 40
CONTENT_PATH = "docs/n.md"
BRANCH = "dev"

_UNSET = object()


def _digest(value: str | bytes) -> str:
    payload = value.encode() if isinstance(value, str) else value
    return hashlib.sha256(payload).hexdigest()


def _blob(content: bytes, sha: str) -> dict[str, str]:
    return {
        "encoding": "base64",
        "content": base64.b64encode(content).decode(),
        "sha": sha,
    }


def _message(caller: str = CALLER_MESSAGE, correlation: str = CORRELATION) -> str:
    return f"{caller}\n\nVoscus-Operation-Id: {correlation}"


def _detail(**overrides):
    """``GET /commits/{sha}`` — the only response that carries ``files``."""
    commit = {
        "sha": COMMIT_SHA,
        "commit": {"message": _message()},
        "parents": [{"sha": PARENT_SHA}],
        "files": [{"filename": CONTENT_PATH}],
    }
    commit.update(overrides)
    return commit


def _list_item(commit=None, **overrides):
    """``GET /commits`` — the abbreviated shape, with no ``files`` key.

    Built by removing ``files`` rather than by writing a separate literal, so a
    field added to the detail fixture cannot silently fail to appear here.
    """
    item = {
        key: value for key, value in (commit or _detail()).items()
        if key != "files"
    }
    item.update(overrides)
    return item


class _RefTransport(FakeTransport):
    """FakeTransport that also routes contents reads by ``?ref=``.

    The verifier reads the same path at two different refs — the commit and its
    parent — and the difference between them is the precondition being checked,
    so a transport keyed only by path could not express these tests at all.
    """

    def __init__(self) -> None:
        super().__init__()
        self._by_ref: dict[str, tuple[int, object]] = {}

    def ref(self, ref: str, status: int, body: object) -> "_RefTransport":
        self._by_ref[ref] = (status, body)
        return self

    def send(self, request):
        if "/contents/" in request.url and "ref=" in request.url:
            ref = request.url.split("ref=", 1)[1].split("&", 1)[0]
            if ref in self._by_ref:
                self.requests.append(request)
                self.calls.append((request.method, request.url))
                status, body = self._by_ref[ref]
                return self._response(status, body)
        return super().send(request)

    def paths(self) -> list[str]:
        return [urlparse(url).path for _method, url in self.calls]

    def searched(self) -> bool:
        """Whether the history-search endpoint was called at all."""
        return any(path.endswith("/commits") for path in self.paths())

    def hydrated(self, sha: str) -> bool:
        return any(path.endswith(f"/commits/{sha}") for path in self.paths())


def _verifier(transport):
    config = make_config()
    client = GitHubClient(GitHubCredential.for_test(), transport, config)
    return GitHubEvidenceVerifier(client, config, clock=lambda: NOW)


def _build(*, listing=None, detail=_UNSET, detail_sha=COMMIT_SHA,
           parent=None, result=None):
    """Wire the list and detail endpoints as separate, differently shaped reads."""
    transport = _RefTransport()
    if detail is _UNSET:
        detail = _detail()
    if detail is not None:
        transport.route("GET", f"/commits/{detail_sha}", 200, detail)
    transport.route(
        "GET", "/commits", 200,
        [_list_item()] if listing is None else listing,
    )
    if parent is None:
        transport.ref(PARENT_SHA, 404, {"message": "Not Found"})
    else:
        transport.ref(PARENT_SHA, 200, parent)
    transport.ref(
        COMMIT_SHA, 200, _blob(CONTENT if result is None else result, "new-blob"),
    )
    return _verifier(transport), transport


def _context(*, known_commit: bool = False, **overrides):
    desired = {
        "path": CONTENT_PATH, "branch": BRANCH,
        "content_sha256": _digest(CONTENT), "content_bytes": len(CONTENT),
        "message_sha256": _digest(CALLER_MESSAGE),
        "content_correlation_id": CORRELATION,
        "expected_sha": None,
    }
    desired.update(overrides)
    context = {
        "ledger_source": "github", "repository": REPOSITORY,
        "operation": "github.update_repository_content",
        "proposed_outcome": "succeeded", "desired_state": desired,
    }
    if known_commit:
        context["external_correlation_id"] = f"content-commit:{COMMIT_SHA}"
    return context


# ---------------------------------------------------------------------------
# The proof holds
# ---------------------------------------------------------------------------


def test_a_correlated_commit_attributes_the_content_update():
    verifier, transport = _build()
    context = _context()
    observed = verifier.inspect(context)
    assert observed is not None
    assert observed.attribution == "operation_correlated"
    assert observed.state["commit_sha"] == COMMIT_SHA
    assert observed.state["parent_sha"] == PARENT_SHA
    assert observed.state["content_sha256"] == _digest(CONTENT)
    # The verified commit rides in the reference: the safe descriptor has no
    # other field that could carry it into the audit.
    assert observed.reference.endswith(f"contents/{CONTENT_PATH}@{COMMIT_SHA}")

    # Read-only and bounded: list, detail, parent content, result content —
    # counted before reattestation, which deliberately re-reads everything.
    assert [method for method, _ in transport.calls] == ["GET"] * len(transport.calls)
    assert len(transport.calls) == 4, transport.paths()

    assert verifier(evidence=observed.descriptor(), context=context) == (
        "github-read-verifier-v1"
    )


def test_the_list_response_carries_no_changed_file_evidence():
    """Search finds a candidate; only the detail lookup can prove the path.

    This is the shape GitHub actually returns, and the reason the two endpoints
    are called in sequence. If a list item ever carried ``files``, every negative
    below would still pass while production silently failed to resolve anything.
    """
    listing = [_list_item()]
    assert "files" not in listing[0]
    assert listing[0]["sha"] == COMMIT_SHA
    assert "Voscus-Operation-Id" in listing[0]["commit"]["message"]
    assert "files" in _detail()

    verifier, transport = _build(listing=listing)
    observed = verifier.inspect(_context())
    assert observed is not None
    assert transport.searched(), "the candidate must be found by searching"
    assert transport.hydrated(COMMIT_SHA), "the candidate must then be hydrated"


def test_the_known_commit_path_still_proves_everything():
    """A commit the ledger already names is read directly and still fully checked."""
    verifier, transport = _build(listing=[])
    observed = verifier.inspect(_context(known_commit=True))
    assert observed is not None
    assert observed.state["commit_sha"] == COMMIT_SHA
    assert not transport.searched(), "a named commit needs no history search"
    assert len(transport.calls) == 3


def test_the_parent_precondition_is_rechecked_on_an_overwrite():
    verifier, _ = _build(parent=_blob(b"older", PARENT_BLOB))
    assert verifier.inspect(_context(expected_sha=PARENT_BLOB)) is not None


# ---------------------------------------------------------------------------
# The detail lookup is the proof, and it must be about the right commit
# ---------------------------------------------------------------------------


def test_a_list_item_with_misleading_files_cannot_substitute_for_the_detail():
    """A generous list response must not stand in for the real proof.

    Production never sees ``files`` here, so a verifier that would accept them is
    a verifier tested against a fiction. The detail lookup is missing, and no
    amount of evidence in the list item may compensate.
    """
    generous = _list_item()
    generous["files"] = [{"filename": CONTENT_PATH}]
    verifier, transport = _build(listing=[generous], detail=None)
    assert verifier.inspect(_context()) is None
    assert transport.hydrated(COMMIT_SHA), "it must at least have tried"


def test_a_missing_detail_lookup_is_inconclusive():
    verifier, _ = _build(detail=None)
    assert verifier.inspect(_context()) is None


def test_a_detail_response_about_another_commit_is_inconclusive():
    """The provider must answer about the commit that was asked for."""
    verifier, _ = _build(detail=_detail(sha=OTHER_SHA))
    assert verifier.inspect(_context()) is None


def test_a_detail_response_without_a_sha_is_inconclusive():
    verifier, _ = _build(detail={"commit": {"message": _message()}})
    assert verifier.inspect(_context()) is None


def test_the_direct_path_does_not_fall_back_to_searching():
    """A wrong answer ends the attempt; it does not earn a second chance.

    The ledger names the commit, and the provider replies about a different one.
    That inconsistency is itself the finding: quietly searching the history
    instead would convert a provider that cannot be trusted into another
    opportunity to resolve.
    """
    verifier, transport = _build(detail=_detail(sha=OTHER_SHA))
    assert verifier.inspect(_context(known_commit=True)) is None
    assert transport.hydrated(COMMIT_SHA)
    assert not transport.searched(), "a mismatched detail must not fall back"


# ---------------------------------------------------------------------------
# Exactly one changed file, exactly this path
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "files",
    [
        [{"filename": "other.md"}],
        [{"filename": CONTENT_PATH}, {"filename": "other.md"}],
        [{"filename": "other.md"}, {"filename": CONTENT_PATH}],
        [],
        "not-a-list",
        [{"path": CONTENT_PATH}],
        ["not-a-dict"],
        [{"filename": None}],
    ],
    ids=["wrong-path", "two-files-ours-first", "two-files-ours-second",
         "empty", "not-a-list", "no-filename-key", "not-a-dict", "null-filename"],
)
def test_the_commit_must_have_changed_exactly_this_one_file(files):
    """The Contents API writes a single path, so anything else is not our commit.

    This is a structural invariant of the operation rather than a guess about
    response size — and it needs no truncation heuristic, because GitHub caps
    ``files`` at 300 entries and a one-file commit is never truncated.
    """
    verifier, _ = _build(detail=_detail(files=files))
    assert verifier.inspect(_context()) is None


# ---------------------------------------------------------------------------
# One leg removed at a time
# ---------------------------------------------------------------------------


def test_a_byte_identical_blob_from_another_commit_is_not_attributed():
    """The confounder this whole mechanism exists for.

    Someone else committed exactly these bytes to exactly this path. Nothing
    ties that change to this operation, so nothing may be resolved from it.
    """
    verifier, _ = _build(listing=[_list_item(commit={
        "sha": COMMIT_SHA, "commit": {"message": "unrelated work"},
        "parents": [{"sha": PARENT_SHA}],
    })])
    assert verifier.inspect(_context()) is None


def test_a_commit_carrying_a_different_correlation_is_not_attributed():
    other = _message(correlation="vc_" + "1a" * 32)
    verifier, _ = _build(listing=[_list_item(_detail(commit={"message": other}))])
    assert verifier.inspect(_context()) is None


def test_the_callers_own_message_must_survive_underneath_the_trailer():
    """Correct token and content, different caller intent.

    The message is part of what was requested, so a commit carrying this token
    above someone else's message is not this operation.
    """
    forged = _message(caller="something else entirely")
    verifier, _ = _build(detail=_detail(commit={"message": forged}))
    assert verifier.inspect(_context()) is None


def test_final_line_whitespace_in_the_message_is_part_of_the_proof():
    """Canonicalization keeps the last line intact, and recovery re-derives it.

    A commit whose caller message differs only by a trailing space is a commit
    for a different request, and the digest comparison must say so.
    """
    verifier, _ = _build(
        detail=_detail(commit={"message": _message(caller=CALLER_MESSAGE + " ")}),
    )
    assert verifier.inspect(_context()) is None
    matching, _ = _build(
        detail=_detail(commit={"message": _message(caller=CALLER_MESSAGE + " ")}),
    )
    assert matching.inspect(
        _context(message_sha256=_digest(CALLER_MESSAGE + " ")),
    ) is not None


def test_a_parent_blob_that_differs_from_expected_sha_is_not_attributed():
    verifier, _ = _build(parent=_blob(b"older", PARENT_BLOB))
    assert verifier.inspect(_context(expected_sha="f" * 40)) is None


def test_a_create_requires_the_path_to_be_absent_in_the_parent():
    absent, _ = _build(parent=None)
    assert absent.inspect(_context(expected_sha=None)) is not None
    present, _ = _build(parent=_blob(b"older", PARENT_BLOB))
    assert present.inspect(_context(expected_sha=None)) is None


def test_the_resulting_content_digest_is_rechecked():
    verifier, _ = _build(result=b"different bytes")
    assert verifier.inspect(_context()) is None


@pytest.mark.parametrize(
    "listing",
    [[], [_list_item(), _list_item(_detail(sha=OTHER_SHA))]],
    ids=["zero-matches", "two-matches"],
)
def test_zero_or_multiple_correlated_commits_stay_unknown(listing):
    verifier, _ = _build(listing=listing)
    assert verifier.inspect(_context()) is None


def test_a_full_page_of_history_may_be_truncated_and_proves_nothing():
    """Uniqueness cannot be established from a listing that might be cut short."""
    verifier, _ = _build(
        listing=[_list_item(_detail(sha=f"{index:040d}")) for index in range(20)],
    )
    assert verifier.inspect(_context()) is None


@pytest.mark.parametrize(
    "item",
    [
        _list_item(_detail(sha="not-a-sha")),
        {"commit": {"message": _message()}, "parents": [{"sha": PARENT_SHA}]},
        _list_item(_detail(commit={"message": None})),
        _list_item(_detail(commit="not-a-dict")),
    ],
    ids=["malformed-sha", "no-sha", "no-message", "malformed-commit"],
)
def test_a_malformed_list_candidate_is_never_hydrated(item):
    verifier, transport = _build(listing=[item])
    assert verifier.inspect(_context()) is None
    assert not transport.hydrated(COMMIT_SHA)


@pytest.mark.parametrize(
    "detail",
    [
        _detail(parents=[]),
        _detail(parents=[{"sha": PARENT_SHA}, {"sha": "9" * 40}]),
        _detail(parents="not-a-list"),
        _detail(parents=[{"sha": "not-a-sha"}]),
        _detail(commit={"message": None}),
    ],
    ids=["root-commit", "merge-commit", "malformed-parents",
         "malformed-parent-sha", "no-message"],
)
def test_a_malformed_commit_detail_is_never_attributed(detail):
    verifier, _ = _build(detail=detail)
    assert verifier.inspect(_context()) is None


@pytest.mark.parametrize(
    "overrides",
    [
        {"content_correlation_id": None},
        {"content_correlation_id": "not-a-token"},
        {"content_correlation_id": CORRELATION.upper()},
        {"message_sha256": None},
        {"content_sha256": None},
        {"path": "../escape.md"},
    ],
    ids=["no-correlation", "malformed-correlation", "uppercase-correlation",
         "no-message-digest", "no-content-digest", "unsafe-path"],
)
def test_incomplete_desired_state_reads_nothing(overrides):
    """Missing evidence is not weak evidence; it is no evidence.

    Each of these must be refused before any provider read, so a malformed
    persisted state cannot even be used to probe the repository.
    """
    verifier, transport = _build()
    assert verifier.inspect(_context(**overrides)) is None
    assert transport.calls == []
