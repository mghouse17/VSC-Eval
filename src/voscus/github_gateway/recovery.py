"""Read-only, operation-specific verification of ambiguous GitHub outcomes.

The verifier owns a credentialed ``GitHubClient`` and issues only fixed GETs.
It never retries a mutation and never accepts an operator's description of
remote state as proof. A submitted evidence digest must match the verifier's
fresh, canonical safe observation and the proposed terminal outcome.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Callable

from voscus.github_gateway.client import GitHubApiResponse, GitHubClient
from voscus.github_gateway.config import GitHubGatewayConfig, canonical_repository
from voscus.github_gateway.errors import GitHubUpstreamError
from voscus.github_gateway.repository import (
    validate_branch,
    validate_content_path,
    validate_ref_name,
    validate_tag,
    validate_workflow_id,
)
from voscus.github_gateway.models import (
    WORKFLOW_RUN_NAME_PREFIX,
    is_correlation_token,
    strip_correlation_trailer,
)

__all__ = ["GitHubEvidenceVerifier", "GitHubStateEvidence"]

_VERIFIER_ID = "github-read-verifier-v1"
_OBJECT_ID = re.compile(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}")
# Bounded history search. A full page may be a truncated page, so a listing
# this long is treated as unprovable rather than as a result.
_COMMIT_PAGE = 20


# How strongly an observation ties the remote state to THIS operation. The
# distinction matters because a final-state match is not attribution: if nothing
# in the observed object could only have come from this request, then equivalent
# state produced by anyone else is indistinguishable from success.
#
#   operation_correlated  a server-owned, unguessable token minted before
#                         dispatch is present in the observed object
#   preflight_transition  the pre-state was observed before dispatch and the
#                         post-state differs as intended -- proves a change
#                         across the window this operation owned, NOT who caused it
#   final_state_only      the observed state equals the requested state, and
#                         nothing distinguishes it from equivalent state
#   effect_absent         the intended effect is not present now
#
# Only operation_correlated may resolve an ambiguous UNKNOWN automatically.
# Everything else records evidence for a named operator and preserves UNKNOWN.
ATTRIBUTION_CORRELATED = "operation_correlated"
ATTRIBUTION_TRANSITION = "preflight_transition"
ATTRIBUTION_FINAL_STATE = "final_state_only"
ATTRIBUTION_EFFECT_ABSENT = "effect_absent"

ATTRIBUTION_CLASSES = frozenset({
    ATTRIBUTION_CORRELATED,
    ATTRIBUTION_TRANSITION,
    ATTRIBUTION_FINAL_STATE,
    ATTRIBUTION_EFFECT_ABSENT,
})


@dataclass(frozen=True, kw_only=True)
class GitHubStateEvidence:
    """One canonical, content-safe observation made directly from GitHub."""

    outcome: str
    reference: str
    digest: str
    observed_at: str
    attribution: str
    state: dict[str, Any]

    def descriptor(self) -> dict[str, str]:
        return {
            "source": "github_api", "reference": self.reference,
            "observed_at": self.observed_at, "digest": self.digest,
            "attribution": self.attribution,
        }


class GitHubEvidenceVerifier:
    """Attest terminal GitHub state using operation-specific read-only queries."""

    def __init__(
        self, client: GitHubClient, config: GitHubGatewayConfig, *,
        clock: Callable[[], datetime] | None = None,
        max_descriptor_age_seconds: int = 300,
    ) -> None:
        self._client = client
        self._config = config
        self._clock = clock or (lambda: datetime.now(UTC))
        self._max_age = timedelta(seconds=max_descriptor_age_seconds)

    @property
    def verifier_id(self) -> str:
        """Stable provenance identifier safe to persist in recovery evidence."""
        return _VERIFIER_ID

    def __call__(self, *, evidence: dict[str, str], context: dict[str, Any]) -> str | None:
        if context.get("ledger_source") != "github":
            return None
        observed_at = _parse_time(evidence.get("observed_at"))
        now = self._clock()
        if (
            evidence.get("source") != "github_api" or observed_at is None
            or observed_at < now - self._max_age
            or observed_at > now + timedelta(seconds=60)
        ):
            return None
        observation = self.inspect(context)
        if observation is None:
            return None
        # Every stable descriptor field is compared, not just the digest. The
        # digest is recomputed from THIS fresh observation, so a caller who
        # relabelled a descriptor -- submitting attribution "operation_correlated"
        # alongside a digest legitimately issued for "final_state_only" -- would
        # otherwise pass unnoticed. observed_at is excluded on purpose: it is the
        # freshness field, already bounded by age above.
        if observation.outcome != context.get("proposed_outcome"):
            return None
        if any(
            evidence.get(field) != value
            for field, value in observation.descriptor().items()
            if field != "observed_at"
        ):
            return None
        return _VERIFIER_ID

    def inspect(  # pylint: disable=too-many-locals
        self, context: dict[str, Any],
    ) -> GitHubStateEvidence | None:
        """Read GitHub once and return conclusive safe state, or ``None``."""
        repository = canonical_repository(str(context.get("repository") or ""))
        if not self._config.is_repository_allowed(repository):
            return None
        operation = str(context.get("operation") or "").removeprefix("github.")
        desired = context.get("desired_state")
        if not isinstance(desired, dict):
            return None
        desired = {
            **desired,
            "external_correlation_id": context.get("external_correlation_id"),
        }
        owner, repo = repository.split("/", 1)
        handlers = {
            "create_pull_request": self._create_pull_request,
            "update_pull_request": self._update_pull_request,
            "merge_pull_request": self._merge_pull_request,
            "delete_branch": self._delete_branch,
            "update_repository_content": self._update_content,
            "create_release": self._create_release,
            "trigger_workflow": self._trigger_workflow,
        }
        handler = handlers.get(operation)
        if handler is None:
            return None
        outcome_state = handler(owner, repo, desired)
        if outcome_state is None:
            return None
        outcome, state, resource, attribution = outcome_state
        if attribution not in ATTRIBUTION_CLASSES:
            raise AssertionError("recovery handler returned an unknown attribution")
        reference = f"github:{repository}:{operation}:{resource}"
        # attribution is inside the digest as well as beside it, so a relabel
        # cannot survive either comparison.
        digest = _digest({
            "reference": reference, "outcome": outcome, "state": state,
            "attribution": attribution,
        })
        return GitHubStateEvidence(
            outcome=outcome, reference=reference, digest=digest,
            observed_at=self._clock().isoformat(), attribution=attribution,
            state=state,
        )

    def _create_pull_request(self, owner, repo, desired):
        head, base = desired.get("head"), desired.get("base")
        if (
            not isinstance(head, str) or not isinstance(base, str)
            or desired.get("preflight_open_match_count") != 0
            or not _safe_pull_refs(head, base)
        ):
            return None
        correlation = _correlation_id(desired.get("external_correlation_id"), "pull")
        if correlation is not None:
            response = self._client.get_pull_request(owner, repo, correlation)
            data = _success_json(response, expected_type=dict, allow_not_found=True)
            candidates = [] if data is None else [data]
        else:
            query_head = head if ":" in head else f"{owner}:{head}"
            response = self._client.list_pull_requests(
                owner, repo, head=query_head, base=base,
            )
            candidates = _success_json(response, expected_type=list)
        matches = [item for item in candidates if _pull_matches(item, desired)]
        if len(matches) != 1:
            return None
        number = _positive_int(matches[0].get("number"))
        if number is None:
            return None
        state = {"pull_number": number, "head": head, "base": base,
                 "draft": desired.get("draft"),
                 "head_sha": desired.get("expected_head_sha")}
        # The preflight proved no matching open PR existed, and exactly one does
        # now. That is a transition across this operation's window -- but a third
        # party opening the same PR in that window is indistinguishable.
        return "succeeded", state, f"pull/{number}", ATTRIBUTION_TRANSITION

    def _update_pull_request(self, owner, repo, desired):
        """Requested fields on the head we observed -- and nothing stronger.

        GitHub offers no way to attribute a metadata PATCH after a lost response.
        The only carriers for a server-owned token are the caller's own title and
        body, and the timeline emits no event at all for a body edit while the
        events it does emit carry the credential's actor, not this operation's.
        So this returns ``final_state_only``: an operator may accept it, and
        automatic recovery will not.

        The head SHA is still required. It cannot attribute the change, but it
        bounds it -- a pull request whose head moved is not the one this
        operation observed, and missing or malformed head data must never
        degrade to comparing fields alone.
        """
        number = _positive_int(desired.get("pull_number"))
        expected_head = desired.get("expected_head_sha")
        if number is None or not _is_object_id(expected_head):
            return None
        response = self._client.get_pull_request(owner, repo, number)
        data = _success_json(response, expected_type=dict, allow_not_found=True)
        if data is None:
            return None
        head = data.get("head") if isinstance(data.get("head"), dict) else {}
        if head.get("sha") != expected_head:
            return None
        checks = []
        if desired.get("state") is not None:
            checks.append(data.get("state") == desired["state"])
        if desired.get("base") is not None:
            base = data.get("base") if isinstance(data.get("base"), dict) else {}
            checks.append(base.get("ref") == desired["base"])
        if desired.get("title_requested") is True:
            checks.append(_text_digest(data.get("title")) == desired.get("title_sha256"))
        if desired.get("body_requested") is True:
            checks.append(_text_digest(data.get("body")) == desired.get("body_sha256"))
        if not checks or not all(checks):
            return None
        state = {"pull_number": number, "matched_fields": len(checks),
                 "head_sha": expected_head}
        return "succeeded", state, f"pull/{number}", ATTRIBUTION_FINAL_STATE

    def _merge_pull_request(self, owner, repo, desired):
        number = _positive_int(desired.get("pull_number"))
        expected = desired.get("expected_head_sha")
        if number is None or not isinstance(expected, str):
            return None
        response = self._client.get_pull_request(owner, repo, number)
        data = _success_json(response, expected_type=dict, allow_not_found=True)
        if data is None:
            return None
        head = data.get("head") if isinstance(data.get("head"), dict) else {}
        if data.get("merged") is not True or head.get("sha") != expected:
            return None
        state = {"pull_number": number, "merged": True, "head_sha": expected}
        # Open at this head before dispatch, merged at this head now. Whoever
        # merged it produced the same observable transition.
        return "succeeded", state, f"pull/{number}", ATTRIBUTION_TRANSITION

    def _delete_branch(self, owner, repo, desired):
        branch = desired.get("branch")
        expected = desired.get("expected_sha")
        if not isinstance(branch, str) or not isinstance(expected, str):
            return None
        if not _safe_branch(branch):
            return None
        response = self._client.get_branch(owner, repo, branch)
        if response.status_code == 404:
            state = {"branch": branch, "exists": False}
            return "succeeded", state, f"branch/{branch}", ATTRIBUTION_TRANSITION
        data = _success_json(response, expected_type=dict)
        commit = data.get("commit") if isinstance(data.get("commit"), dict) else {}
        if commit.get("sha") == expected:
            # Only the current net state is proven. The delete could have
            # succeeded and a third party recreated the branch at the same SHA,
            # so "nothing happened" is an observation, not a conclusion.
            state = {"branch": branch, "exists": True, "sha": expected}
            return "failed", state, f"branch/{branch}", ATTRIBUTION_EFFECT_ABSENT
        return None

    def _update_content(  # pylint: disable=too-many-return-statements
        self, owner, repo, desired,
    ):
        """Find the one commit this operation produced, and prove it is that one.

        A matching file is not evidence: anyone can write the same bytes. What
        makes this attributable is the server-owned correlation minted before
        dispatch and carried into the commit message as a trailer, which cannot
        be guessed and could only have come from this request.

        Seven things must hold about a single hydrated commit: the provider
        answered about the commit that was asked for, it has exactly one parent,
        it carries this operation's trailer, the caller's own canonical message
        sits underneath that trailer, it changed exactly one file and that file
        is the requested path, its parent held the blob the caller asserted, and
        the resulting content is the content that was sent. Anything short of all
        seven preserves UNKNOWN.
        """
        path, branch = desired.get("path"), desired.get("branch")
        expected_digest = desired.get("content_sha256")
        message_sha = desired.get("message_sha256")
        correlation = desired.get("content_correlation_id")
        if not all(
            isinstance(value, str)
            for value in (path, branch, expected_digest, message_sha)
        ):
            return None
        if not is_correlation_token(correlation) or not _safe_content_location(
            path, branch
        ):
            return None

        commit = self._correlated_commit(owner, repo, desired, correlation)
        if commit is None:
            return None
        commit_sha = commit.get("sha")
        parents = commit.get("parents")
        # Exactly one parent: a content write produces a linear commit, so a
        # merge or a root commit is not the commit this operation made.
        if not _is_object_id(commit_sha) or not isinstance(parents, list):
            return None
        if len(parents) != 1 or not isinstance(parents[0], dict):
            return None
        parent_sha = parents[0].get("sha")
        if not _is_object_id(parent_sha):
            return None

        stripped = strip_correlation_trailer(
            (commit.get("commit") or {}).get("message")
            if isinstance(commit.get("commit"), dict) else None
        )
        if stripped is None or stripped[1] != correlation:
            return None
        if hashlib.sha256(stripped[0].encode("utf-8")).hexdigest() != message_sha:
            return None
        if not _commit_changed_exactly(commit, path):
            return None
        if not self._parent_precondition_holds(
            owner, repo, path, parent_sha, desired.get("expected_sha")
        ):
            return None
        if self._content_digest_at(owner, repo, path, commit_sha) != expected_digest:
            return None

        state = {"path": path, "branch": branch, "content_sha256": expected_digest,
                 "commit_sha": commit_sha, "parent_sha": parent_sha,
                 "expected_sha": desired.get("expected_sha")}
        return (
            "succeeded", state, f"contents/{path}@{commit_sha}",
            ATTRIBUTION_CORRELATED,
        )

    def _correlated_commit(self, owner, repo, desired, correlation):
        """The commit carrying this correlation, in full detail, or ``None``.

        Search and proof are separate steps because GitHub separates them. A
        list-commits response carries the sha, the commit metadata and the
        parents, but **not** ``files`` — only the per-commit detail endpoint
        does. So the listing can locate a candidate by its trailer and nothing
        more; every structural and content check then runs against the hydrated
        detail object.

        Two ways in, converging on the same hydration. When the successful
        response reached us before the failure, the ledger already names the
        commit and it is read directly. Otherwise the branch history is searched,
        filtered by the path, and exactly one correlated candidate is required.
        """
        known = _correlation_id_hex(
            desired.get("external_correlation_id"), "content-commit",
        )
        if known is not None:
            # No fallback to searching. A provider that answers about the wrong
            # commit is one whose answers cannot be trusted, so a mismatch here
            # must end the attempt rather than earn a second chance.
            return self._commit_detail(owner, repo, known)
        candidate = self._correlated_candidate(owner, repo, desired, correlation)
        if candidate is None:
            return None
        return self._commit_detail(owner, repo, candidate)

    def _correlated_candidate(self, owner, repo, desired, correlation) -> str | None:
        """The SHA of the one listed commit whose message carries the trailer."""
        response = self._client.list_commits(
            owner, repo, sha=desired["branch"], path=desired["path"],
            per_page=_COMMIT_PAGE,
        )
        listing = _success_json(response, expected_type=list)
        # A full page may be a truncated page, and uniqueness cannot be proven
        # from a truncated one.
        if len(listing) >= _COMMIT_PAGE:
            return None
        matches = [
            item for item in listing
            if isinstance(item, dict) and _carries_correlation(item, correlation)
        ]
        if len(matches) != 1:
            return None
        sha = matches[0].get("sha")
        return sha if _is_object_id(sha) else None

    def _commit_detail(self, owner, repo, sha: str) -> dict[str, Any] | None:
        """Hydrate one commit, requiring the answer to be about that commit.

        The identity check is not ceremony: without it a provider could return
        any commit at all and the remaining checks would run against evidence
        that was never asked for.
        """
        response = self._client.get_commit(owner, repo, sha)
        data = _success_json(response, expected_type=dict, allow_not_found=True)
        if not isinstance(data, dict) or data.get("sha") != sha:
            return None
        return data

    def _parent_precondition_holds(  # pylint: disable=too-many-arguments
        self, owner, repo, path, parent_sha, expected_sha,
    ) -> bool:
        """The state the caller asserted the file was in before the write."""
        response = self._client.get_content(owner, repo, path, parent_sha)
        data = _success_json(response, expected_type=dict, allow_not_found=True)
        if expected_sha is None:
            # A create: the path must not have existed in the parent.
            return data is None
        return isinstance(data, dict) and data.get("sha") == expected_sha

    def _content_digest_at(self, owner, repo, path, ref) -> str | None:
        response = self._client.get_content(owner, repo, path, ref)
        data = _success_json(response, expected_type=dict, allow_not_found=True)
        if data is None or data.get("encoding") != "base64":
            return None
        try:
            encoded = "".join(str(data.get("content", "")).split())
            return hashlib.sha256(
                base64.b64decode(encoded, validate=True)
            ).hexdigest()
        except (ValueError, TypeError):
            return None

    def _create_release(self, owner, repo, desired):
        tag = desired.get("tag_name")
        if not isinstance(tag, str) or not _safe_tag(tag):
            return None
        response = self._client.get_release_by_tag(owner, repo, tag)
        data = _success_json(response, expected_type=dict, allow_not_found=True)
        if data is None:
            return None
        checks = (
            data.get("tag_name") == tag,
            data.get("target_commitish") == desired.get("target_commitish"),
            data.get("draft") is desired.get("draft"),
            data.get("prerelease") is desired.get("prerelease"),
        )
        if not all(checks):
            return None
        # The preflight records tag_exists but refuses only a KNOWN duplicate --
        # an unverifiable read passes through -- so absence was never proven and
        # a pre-existing identical tag is indistinguishable from this release.
        state = {"tag_name": tag, "id": data.get("id")}
        return "succeeded", state, f"release/{tag}", ATTRIBUTION_FINAL_STATE

    def _trigger_workflow(  # pylint: disable=too-many-return-statements
        self, owner, repo, desired,
    ):
        workflow_id, ref = desired.get("workflow_id"), desired.get("ref")
        run_id = _correlation_id(desired.get("external_correlation_id"), "workflow-run")
        correlation = _correlation_value(
            desired.get("external_correlation_id"), "workflow-correlation"
        )
        if not isinstance(workflow_id, str) or not isinstance(ref, str):
            return None
        if not _safe_workflow(workflow_id, ref):
            return None
        if run_id is not None:
            response = self._client.get_workflow_run(owner, repo, run_id)
            data = _success_json(response, expected_type=dict, allow_not_found=True)
            matches = (
                [] if data is None
                or not _workflow_run_matches(data, workflow_id, ref, run_id)
                else [data]
            )
        elif correlation is not None:
            if desired.get("workflow_correlation_id") != correlation:
                return None
            response = self._client.list_workflow_runs(
                owner, repo, workflow_id, branch=ref,
            )
            listing = _success_json(response, expected_type=dict)
            runs = listing.get("workflow_runs")
            if not isinstance(runs, list):
                raise GitHubUpstreamError(
                    detail="github workflow-run listing was malformed"
                )
            matches = [
                item for item in runs
                if _correlated_workflow_run_matches(
                    item, workflow_id, ref, correlation,
                )
            ]
        else:
            return None
        if len(matches) != 1:
            return None
        run_id = _positive_int(matches[0].get("id"))
        if run_id is None:
            return None
        state = {"workflow_run_id": run_id, "workflow_id": workflow_id,
                 "ref": ref, "event": "workflow_dispatch"}
        return (
            "succeeded", state, f"workflow-run/{run_id}", ATTRIBUTION_CORRELATED,
        )


def _success_json(
    response: GitHubApiResponse, *, expected_type: type,
    allow_not_found: bool = False,
):
    if allow_not_found and response.status_code == 404:
        return None
    if not response.ok:
        raise GitHubUpstreamError(detail="github recovery read failed")
    if not isinstance(response.json, expected_type):
        raise GitHubUpstreamError(detail="github recovery response was malformed")
    return response.json


def _digest(value: dict[str, Any]) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _text_digest(value: Any) -> str | None:
    return hashlib.sha256(value.encode("utf-8")).hexdigest() if isinstance(value, str) else None


def _positive_int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)


def _safe_branch(value: str) -> bool:
    try:
        validate_branch(value)
    except ValueError:
        return False
    return "#" not in value


def _safe_tag(value: str) -> bool:
    try:
        validate_tag(value)
    except ValueError:
        return False
    return "#" not in value


def _safe_content_location(path: str, branch: str) -> bool:
    try:
        validate_content_path(path)
        validate_branch(branch)
    except ValueError:
        return False
    return not any(marker in path or marker in branch for marker in ("?", "#"))


def _safe_pull_refs(head: str, base: str) -> bool:
    try:
        validate_branch(base)
        if ":" in head:
            owner, separator, branch = head.partition(":")
            if not separator or not owner or any(char in owner for char in "/?#"):
                return False
            validate_branch(branch)
        else:
            validate_branch(head)
    except ValueError:
        return False
    return not any(marker in head or marker in base for marker in ("?", "#"))


def _pull_matches(data: Any, desired: dict[str, Any]) -> bool:
    if not isinstance(data, dict):
        return False
    head = data.get("head") if isinstance(data.get("head"), dict) else {}
    base = data.get("base") if isinstance(data.get("base"), dict) else {}
    desired_head = desired.get("head")
    head_matches = (
        head.get("label") == desired_head
        if isinstance(desired_head, str) and ":" in desired_head
        else head.get("ref") == desired_head
    )
    return all((
        data.get("state") == "open",
        head_matches,
        base.get("ref") == desired.get("base"),
        data.get("draft") is desired.get("draft"),
        _text_digest(data.get("title")) == desired.get("title_sha256"),
        _text_digest(data.get("body")) == desired.get("body_sha256"),
        desired.get("expected_head_sha") is None
        or head.get("sha") == desired.get("expected_head_sha"),
    ))


def _is_object_id(value: Any) -> bool:
    """A Git object id, in the two widths GitHub emits."""
    return isinstance(value, str) and _OBJECT_ID.fullmatch(value) is not None


def _correlation_id_hex(value: Any, prefix: str) -> str | None:
    """Parse ``<prefix>:<object id>``, rejecting every other vocabulary.

    Four correlation prefixes now share this column, so a parser that accepted a
    loose shape could read one operation's identity as another's.
    """
    if not isinstance(value, str):
        return None
    marker = f"{prefix}:"
    if not value.startswith(marker):
        return None
    raw = value.removeprefix(marker)
    return raw if _is_object_id(raw) else None


def _carries_correlation(commit: dict[str, Any], correlation: str) -> bool:
    """The commit message ends in exactly this operation's trailer."""
    body = commit.get("commit")
    message = body.get("message") if isinstance(body, dict) else None
    stripped = strip_correlation_trailer(message)
    return stripped is not None and stripped[1] == correlation


def _commit_changed_exactly(commit: dict[str, Any], path: str) -> bool:
    """The commit changed exactly one file, and that file is this path.

    Read from the commit DETAIL response — never from a list item, which carries
    no ``files`` at all — and never from the tree, which holds every file in the
    repository and would therefore attest a correlated commit that changed
    something else.

    "Exactly one" is a structural invariant of the operation rather than a
    heuristic: the Contents API creates a single-path commit, so anything else is
    not the commit this operation made. It also sidesteps truncation entirely.
    GitHub caps ``files`` at 300 entries and publishes no changed-file count, so
    a size-consistency check could only ever have been invented; a one-file
    commit is never truncated, and a commit with more files is already
    disqualified.
    """
    files = commit.get("files")
    if not isinstance(files, list) or len(files) != 1:
        return False
    entry = files[0]
    return isinstance(entry, dict) and entry.get("filename") == path


def _correlation_id(value: Any, prefix: str) -> int | None:
    if not isinstance(value, str):
        return None
    marker = f"{prefix}:"
    if not value.startswith(marker):
        return None
    raw = value.removeprefix(marker)
    return int(raw) if raw.isascii() and raw.isdigit() and int(raw) > 0 else None


def _correlation_value(value: Any, prefix: str) -> str | None:
    if not isinstance(value, str):
        return None
    marker = f"{prefix}:"
    raw = value.removeprefix(marker) if value.startswith(marker) else ""
    if (
        not raw.startswith("vc_") or len(raw) != 67
        or any(char not in "0123456789abcdef" for char in raw[3:])
    ):
        return None
    return raw


def _safe_workflow(workflow_id: str, ref: str) -> bool:
    try:
        validate_workflow_id(workflow_id)
        validate_ref_name(ref)
    except ValueError:
        return False
    return not any(marker in workflow_id or marker in ref for marker in ("?", "#"))


def _workflow_run_matches(
    data: dict[str, Any], workflow_id: str, ref: str, run_id: int,
) -> bool:
    if data.get("id") != run_id or data.get("event") != "workflow_dispatch":
        return False
    if data.get("head_branch") != ref:
        return False
    if workflow_id.isdigit():
        return data.get("workflow_id") == int(workflow_id)
    path = data.get("path")
    if not isinstance(path, str):
        return False
    configured_path = path.split("@", 1)[0]
    return configured_path.rsplit("/", 1)[-1] == workflow_id


def _correlated_workflow_run_matches(
    data: Any, workflow_id: str, ref: str, correlation: str,
) -> bool:
    if not isinstance(data, dict):
        return False
    run_id = _positive_int(data.get("id"))
    if (
        run_id is None or data.get("event") != "workflow_dispatch"
        or data.get("head_branch") != ref
        or data.get("display_title") != f"{WORKFLOW_RUN_NAME_PREFIX}{correlation}"
    ):
        return False
    if workflow_id.isdigit():
        return data.get("workflow_id") == int(workflow_id)
    path = data.get("path")
    if not isinstance(path, str):
        return False
    return path.split("@", 1)[0].rsplit("/", 1)[-1] == workflow_id
