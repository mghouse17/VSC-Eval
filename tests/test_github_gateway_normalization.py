"""Normalization: typed requests → canonical Action (requested/observed split, R2)."""

from __future__ import annotations

import pytest

from voscus.github_gateway import (
    CreatePullRequest,
    CreateRelease,
    DeleteBranch,
    MergePullRequest,
    TriggerWorkflow,
    UpdatePullRequest,
    UpdateRepositoryContent,
)
from voscus.github_gateway.auth import GitHubCredential
from voscus.github_gateway.client import GitHubClient
from voscus.github_gateway.errors import (
    InvalidRequestError,
    ObservationUnavailableError,
    UnsupportedOperationError,
)
from voscus.github_gateway.fingerprint import ledger_fingerprint
from voscus.github_gateway import preflight, repository
from tests.github_gateway_support import ACTOR, FakeTransport, make_config, branch_json, pr_json

_O, _R = "octocat", "hello-world"


def _assess(request, transport):
    config = make_config()
    client = GitHubClient(GitHubCredential.for_test(), transport, config)
    return preflight.assess(request, ACTOR.actor_id, config, client)


def test_create_pr_action_shape():
    assessment = _assess(
        CreatePullRequest(owner=_O, repository=_R, title="Add x", head="feat", base="dev"),
        FakeTransport())
    action = assessment.action
    assert action.target_system == "github"
    assert action.action_type == "code_write"
    assert action.payload["requested"]["operation"] == "create_pull_request"
    assert action.payload["observed"]["operation"] == "create_pull_request"
    assert action.payload["observed"]["protected_base"] is False


def test_create_pr_rejects_an_existing_open_head_base_pair():
    existing = {
        **pr_json(number=4, head="abc", base="dev"),
        "head": {"ref": "feat", "label": "octocat:feat", "sha": "abc"},
    }
    transport = FakeTransport().route("GET", "/pulls", 200, [existing])
    with pytest.raises(UnsupportedOperationError):
        _assess(
            CreatePullRequest(
                owner=_O, repository=_R, title="Add x", head="feat", base="dev"
            ),
            transport,
        )


def test_create_pr_rejects_a_malformed_provider_listing():
    transport = FakeTransport().route("GET", "/pulls", 200, {"unexpected": "shape"})
    with pytest.raises(ObservationUnavailableError):
        _assess(
            CreatePullRequest(
                owner=_O, repository=_R, title="Add x", head="feat", base="dev"
            ),
            transport,
        )


def test_create_pr_treats_unavailable_head_observation_as_retryable_unknown():
    transport = FakeTransport().route("GET", "/branches/feat", 503, {})
    with pytest.raises(ObservationUnavailableError):
        _assess(
            CreatePullRequest(
                owner=_O, repository=_R, title="Add x", head="feat", base="dev",
                expected_head_sha="a" * 40,
            ),
            transport,
        )


def test_client_uses_attributable_github_api_version():
    class CaptureTransport(FakeTransport):
        request = None

        def send(self, request):
            self.request = request
            return super().send(request)

    transport = CaptureTransport()
    _assess(
        CreatePullRequest(owner=_O, repository=_R, title="x", head="feat", base="dev"),
        transport,
    )
    assert transport.request.headers["X-GitHub-Api-Version"] == "2026-03-10"


def test_merge_action_separates_requested_and_observed():
    transport = FakeTransport().route("GET", "/pulls/7", 200, pr_json(number=7, head="abc", base="main"))
    assessment = _assess(
        MergePullRequest(owner=_O, repository=_R, pull_number=7, merge_method="squash",
                         expected_head_sha="abc"), transport)
    requested = assessment.action.payload["requested"]
    observed = assessment.action.payload["observed"]
    assert requested["merge_method"] == "squash"        # caller intent
    assert observed["protected_base"] is True           # independently observed
    assert observed["head_sha_stale"] is False


def test_content_payload_carries_only_digests_not_raw_bytes():
    assessment = _assess(
        UpdateRepositoryContent(owner=_O, repository=_R, path="docs/x.md", branch="dev",
                                message="m", content=b"TOP_SECRET_BYTES"),
        FakeTransport())
    requested = assessment.action.payload["requested"]
    assert "content_sha256" in requested and "content_size" in requested
    assert "TOP_SECRET_BYTES" not in str(assessment.action.payload)


def test_workflow_payload_carries_input_names_and_digests_only():
    transport = FakeTransport().route(
        "GET", "/actions/workflows/ci.yml", 200, {"name": "CI", "state": "active"}
    )
    assessment = _assess(
        TriggerWorkflow(owner=_O, repository=_R, workflow_id="ci.yml", ref="dev",
                        inputs={"token": "SECRET_INPUT_VALUE"}), transport)
    requested = assessment.action.payload["requested"]
    assert requested["input_names"] == ["token"]
    assert "SECRET_INPUT_VALUE" not in str(assessment.action.payload)


def test_workflow_correlation_input_is_reserved_for_the_gateway():
    request = TriggerWorkflow(
        owner=_O, repository=_R, workflow_id="ci.yml", ref="dev",
        inputs={"voscus_correlation_id": "caller-chosen"},
    )
    with pytest.raises(InvalidRequestError) as excinfo:
        _assess(request, FakeTransport())
    assert "correlation input" in (excinfo.value.detail or "")


def test_workflow_without_verified_correlation_contract_is_denied():
    transport = (
        FakeTransport()
        .route(
            "GET", "/actions/workflows/ci.yml", 200,
            {"name": "CI", "state": "active"},
        )
        .route(
            "GET", "/contents/.github/workflows/ci.yml", 200,
            {"encoding": "base64", "content": "bmFtZTogQ0kK"},
        )
    )
    with pytest.raises(UnsupportedOperationError) as excinfo:
        _assess(
            TriggerWorkflow(
                owner=_O, repository=_R, workflow_id="ci.yml", ref="dev"
            ),
            transport,
        )
    assert "correlation contract" in (excinfo.value.detail or "")


def test_ledger_fingerprint_is_stable_and_request_specific():
    a = CreatePullRequest(owner=_O, repository=_R, title="t", head="feat", base="dev")
    b = CreatePullRequest(owner=_O, repository=_R, title="different", head="feat", base="dev")
    assert ledger_fingerprint(a) == ledger_fingerprint(a)
    assert ledger_fingerprint(a) != ledger_fingerprint(b)


# --- validators --------------------------------------------------------------

@pytest.mark.parametrize("ref", ["-x", "a..b", "a~b", "a b", "a:b", "tip/", "x.lock"])
def test_invalid_refs_rejected(ref):
    with pytest.raises(InvalidRequestError):
        repository.validate_ref_name(ref)


@pytest.mark.parametrize("path", ["/abs", "a/../b", "x\x00y"])
def test_invalid_content_paths_rejected(path):
    with pytest.raises(InvalidRequestError):
        repository.validate_content_path(path)


def test_valid_ref_and_path_accepted():
    assert repository.validate_branch("feature/new-thing") == "feature/new-thing"
    assert repository.validate_content_path("src/app/main.py") == "src/app/main.py"


def test_update_pr_reopen_and_delete_shapes():
    transport = FakeTransport().route("GET", "/pulls/2", 200, pr_json(number=2, state="closed"))
    assessment = _assess(UpdatePullRequest(owner=_O, repository=_R, pull_number=2, state="open"),
                         transport)
    assert assessment.action.payload["observed"]["pr_reopening"] is True
    del_assess = _assess(
        DeleteBranch(owner=_O, repository=_R, branch="feature", expected_sha="s"),
        FakeTransport().route("GET", "/branches/feature", 200, branch_json("s"))
        .route("GET", "/repos/octocat/hello-world", 200, {"default_branch": "main"}))
    assert del_assess.action.payload["observed"]["default_branch"] is False


def test_release_action_shape():
    assessment = _assess(
        CreateRelease(owner=_O, repository=_R, tag_name="v1.0.0", target_commitish="main",
                      draft=True), FakeTransport())
    assert assessment.action.payload["observed"]["draft_release"] is True
    assert assessment.action.payload["observed"]["public_release"] is False
