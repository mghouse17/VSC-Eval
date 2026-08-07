"""Concrete GitHub recovery evidence is derived only from fixed GETs."""

from __future__ import annotations

import base64
import hashlib
from datetime import UTC, datetime, timedelta

import pytest

from tests.github_gateway_support import (
    HEAD_SHA,
    FakeTransport,
    make_config,
    pr_json,
)
from voscus.app import create_app
from voscus.config import Config
from voscus.github_gateway.auth import GitHubCredential
from voscus.github_gateway.client import GitHubClient
from voscus.github_gateway.errors import GitHubUpstreamError
from voscus.github_gateway.recovery import GitHubEvidenceVerifier

NOW = datetime(2026, 8, 1, 12, 0, tzinfo=UTC)
REPOSITORY = "octocat/hello-world"


def _digest(value: str | bytes | None):
    if value is None:
        return None
    payload = value.encode() if isinstance(value, str) else value
    return hashlib.sha256(payload).hexdigest()


def _verifier(transport):
    config = make_config()
    client = GitHubClient(GitHubCredential.for_test(), transport, config)
    return GitHubEvidenceVerifier(client, config, clock=lambda: NOW)


def _context(operation, desired, outcome="succeeded", correlation=None):
    context = {
        "ledger_source": "github", "repository": REPOSITORY,
        "operation": f"github.{operation}", "proposed_outcome": outcome,
        "desired_state": desired,
    }
    if correlation is not None:
        context["external_correlation_id"] = correlation
    return context


def _assert_attested(verifier, context):
    observed = verifier.inspect(context)
    assert observed is not None
    assert verifier(evidence=observed.descriptor(), context=context) == (
        "github-read-verifier-v1"
    )
    return observed


def test_delete_branch_verifies_success_from_absence_and_failure_from_same_sha():
    missing = _verifier(FakeTransport())
    context = _context(
        "delete_branch", {"branch": "feature", "expected_sha": "abc"}
    )
    assert _assert_attested(missing, context).state == {
        "branch": "feature", "exists": False
    }

    present = _verifier(
        FakeTransport().route(
            "GET", "/branches/feature", 200, {"commit": {"sha": "abc"}}
        )
    )
    failed = _context(
        "delete_branch", {"branch": "feature", "expected_sha": "abc"},
        outcome="failed",
    )
    assert _assert_attested(present, failed).outcome == "failed"


def _update_pr_context(**overrides):
    desired = {
        "pull_number": 7, "expected_head_sha": HEAD_SHA, "state": "closed",
        "base": "release", "title_requested": True, "body_requested": True,
        "title_sha256": _digest("new title"), "body_sha256": _digest("new body"),
    }
    desired.update(overrides)
    return _context("update_pull_request", desired)


def _update_pr_transport(**pull_overrides):
    return FakeTransport().route(
        "GET", "/pulls/7", 200,
        {**pr_json(number=7, state="closed", base="release"),
         "title": "new title", "body": "new body", **pull_overrides},
    )


def test_pull_request_update_and_merge_have_operation_specific_proof():
    observed = _assert_attested(
        _verifier(_update_pr_transport()), _update_pr_context(),
    )
    assert observed.state["matched_fields"] == 4
    assert observed.state["head_sha"] == HEAD_SHA
    # Every requested field matches on the head we observed, and that is still
    # only final-state evidence: nothing here says Voscus made the change.
    assert observed.attribution == "final_state_only"


def test_pull_request_update_requires_the_head_it_observed():
    """Missing or moved head data must not degrade to matching fields alone."""
    verifier = _verifier(_update_pr_transport())
    assert verifier.inspect(_update_pr_context(expected_head_sha=None)) is None
    assert verifier.inspect(_update_pr_context(expected_head_sha="abc")) is None
    moved = _verifier(_update_pr_transport(head={"sha": "b" * 40}))
    assert moved.inspect(_update_pr_context()) is None


def test_a_third_party_producing_the_requested_fields_is_not_attributed():
    """The confounder this classification exists to describe.

    Someone else sets exactly the title, body, state and base that were
    requested, on the same unmoved head. The remote state is indistinguishable
    from success, so the verifier reports it — and labels it as evidence an
    operator must judge, never as correlation.
    """
    observed = _verifier(_update_pr_transport()).inspect(_update_pr_context())
    assert observed is not None
    assert observed.attribution == "final_state_only"
    assert observed.attribution != "operation_correlated"


def test_merge_and_delete_prove_a_transition_not_an_author():
    """Both observe a real pre-state change and still cannot name who caused it."""
    merged = _assert_attested(
        _verifier(FakeTransport().route(
            "GET", "/pulls/7", 200,
            {**pr_json(number=7, head="abc"), "merged": True},
        )),
        _context("merge_pull_request", {
            "pull_number": 7, "expected_head_sha": "abc", "merge_method": "squash",
        }),
    )
    assert merged.attribution == "preflight_transition"

    deleted = _assert_attested(
        _verifier(FakeTransport()),
        _context("delete_branch", {"branch": "feature", "expected_sha": "abc"}),
    )
    assert deleted.attribution == "preflight_transition"


def test_a_branch_still_at_its_pre_dispatch_sha_is_never_auto_resolvable():
    """``effect_absent`` is an observation, not a conclusion.

    The delete could have succeeded and a third party recreated the branch at
    the same SHA, so the failure this reports is not proven history.
    """
    observed = _assert_attested(
        _verifier(FakeTransport().route(
            "GET", "/branches/feature", 200, {"commit": {"sha": "abc"}},
        )),
        _context(
            "delete_branch", {"branch": "feature", "expected_sha": "abc"},
            outcome="failed",
        ),
    )
    assert observed.outcome == "failed"
    assert observed.attribution == "effect_absent"


def test_a_relabelled_descriptor_is_refused():
    """A digest issued for one classification cannot be resubmitted as another.

    The digest recomputes from the fresh observation and would still match, so
    the attribution field has to be compared in its own right.
    """
    verifier = _verifier(_update_pr_transport())
    context = _update_pr_context()
    honest = verifier.inspect(context).descriptor()
    assert verifier(evidence=honest, context=context) == "github-read-verifier-v1"
    forged = {**honest, "attribution": "operation_correlated"}
    assert verifier(evidence=forged, context=context) is None


def test_merge_still_binds_its_head():

    merge_transport = FakeTransport().route(
        "GET", "/pulls/7", 200,
        {**pr_json(number=7, head="abc"), "merged": True},
    )
    merge = _context("merge_pull_request", {
        "pull_number": 7, "expected_head_sha": "abc", "merge_method": "squash",
    })
    assert _assert_attested(_verifier(merge_transport), merge).state["merged"] is True


def test_create_pull_request_recovery_requires_one_exact_post_preflight_match():
    created = {
        **pr_json(number=17, draft=True, head="abc", base="main"),
        "head": {"ref": "feature", "label": "octocat:feature", "sha": "abc"},
        "title": "safe title", "body": "safe body",
    }
    desired = {
        "head": "feature", "base": "main", "draft": True,
        "title_sha256": _digest("safe title"),
        "body_sha256": _digest("safe body"),
        "preflight_open_match_count": 0,
    }
    transport = FakeTransport().route("GET", "/pulls", 200, [created])
    observed = _assert_attested(
        _verifier(transport), _context("create_pull_request", desired)
    )
    assert observed.state["pull_number"] == 17
    assert "head=octocat%3Afeature" in transport.calls[0][1]

    ambiguous = FakeTransport().route("GET", "/pulls", 200, [created, created])
    assert _verifier(ambiguous).inspect(
        _context("create_pull_request", desired)
    ) is None


def test_workflow_dispatch_recovery_uses_provider_returned_run_id():
    transport = FakeTransport().route(
        "GET", "/actions/runs/42", 200,
        {"id": 42, "workflow_id": 9, "event": "workflow_dispatch",
         "head_branch": "main", "path": ".github/workflows/deploy.yml@main"},
    )
    desired = {"workflow_id": "deploy.yml", "ref": "main", "input_names": []}
    observed = _assert_attested(
        _verifier(transport),
        _context("trigger_workflow", desired, correlation="workflow-run:42"),
    )
    assert observed.state["workflow_run_id"] == 42


def test_workflow_dispatch_recovery_correlates_a_lost_dispatch_response():
    correlation = "vc_" + "a" * 64
    run = {
        "id": 43,
        "workflow_id": 9,
        "event": "workflow_dispatch",
        "head_branch": "main",
        "display_title": f"voscus:{correlation}",
        "path": ".github/workflows/deploy.yml@main",
    }
    transport = FakeTransport().route(
        "GET", "/actions/workflows/deploy.yml/runs", 200,
        {"workflow_runs": [run]},
    )
    desired = {
        "workflow_id": "deploy.yml", "ref": "main", "input_names": [],
        "workflow_correlation_id": correlation,
    }
    observed = _assert_attested(
        _verifier(transport),
        _context(
            "trigger_workflow", desired,
            correlation=f"workflow-correlation:{correlation}",
        ),
    )
    assert observed.state["workflow_run_id"] == 43
    assert "event=workflow_dispatch" in transport.calls[0][1]
    assert "branch=main" in transport.calls[0][1]


@pytest.mark.parametrize("runs", [[], [
    {
        "id": 43, "workflow_id": 9, "event": "workflow_dispatch",
        "head_branch": "main", "display_title": "voscus:vc_" + "b" * 64,
        "path": ".github/workflows/deploy.yml@main",
    },
    {
        "id": 44, "workflow_id": 9, "event": "workflow_dispatch",
        "head_branch": "main", "display_title": "voscus:vc_" + "b" * 64,
        "path": ".github/workflows/deploy.yml@main",
    },
]])
def test_workflow_correlation_recovery_refuses_zero_or_multiple_matches(runs):
    correlation = "vc_" + "b" * 64
    transport = FakeTransport().route(
        "GET", "/actions/workflows/deploy.yml/runs", 200,
        {"workflow_runs": runs},
    )
    desired = {
        "workflow_id": "deploy.yml", "ref": "main", "input_names": [],
        "workflow_correlation_id": correlation,
    }
    context = _context(
        "trigger_workflow", desired,
        correlation=f"workflow-correlation:{correlation}",
    )
    assert _verifier(transport).inspect(context) is None


def test_release_verification_compares_safe_desired_state():
    release_transport = FakeTransport().route(
        "GET", "/releases/tags/v1", 200,
        {"id": 9, "tag_name": "v1", "target_commitish": "abc",
         "draft": False, "prerelease": True},
    )
    release = _context("create_release", {
        "tag_name": "v1", "target_commitish": "abc",
        "draft": False, "prerelease": True,
    })
    observed = _assert_attested(_verifier(release_transport), release)
    assert observed.state["id"] == 9
    # The preflight refuses only a KNOWN duplicate tag, so absence was never
    # proven and a pre-existing identical release is indistinguishable.
    assert observed.attribution == "final_state_only"


def test_ambiguous_unsupported_or_mismatched_evidence_is_never_attested():
    verifier = _verifier(
        FakeTransport().route(
            "GET", "/pulls/7", 200,
            {**pr_json(number=7, head="different"), "merged": False},
        )
    )
    context = _context("merge_pull_request", {
        "pull_number": 7, "expected_head_sha": "abc", "merge_method": "merge",
    })
    assert verifier.inspect(context) is None
    workflow = _context("trigger_workflow", {
        "workflow_id": "deploy.yml", "ref": "main", "input_names": []
    })
    assert verifier.inspect(workflow) is None
    create_pr = _context("create_pull_request", {
        "head": "feature", "base": "main", "draft": False,
        "title_sha256": _digest("title"), "body_sha256": None,
    })
    assert verifier.inspect(create_pr) is None

    delete = _context("delete_branch", {"branch": "feature", "expected_sha": "abc"})
    observed = _verifier(FakeTransport()).inspect(delete)
    assert observed is not None
    bad = {**observed.descriptor(), "digest": "0" * 64}
    assert _verifier(FakeTransport())(evidence=bad, context=delete) is None
    stale = {**observed.descriptor(), "observed_at": (NOW - timedelta(hours=1)).isoformat()}
    assert _verifier(FakeTransport())(evidence=stale, context=delete) is None


def test_provider_errors_are_unresolved_infrastructure_failures():
    verifier = _verifier(
        FakeTransport().route("GET", "/branches/feature", 503, {"message": "down"})
    )
    context = _context(
        "delete_branch", {"branch": "feature", "expected_sha": "abc"}
    )
    with pytest.raises(GitHubUpstreamError):
        verifier.inspect(context)


def test_tampered_recovery_paths_are_rejected_before_any_github_read():
    transport = FakeTransport()
    verifier = _verifier(transport)
    unsafe_branch = _context(
        "delete_branch", {"branch": "main#fragment", "expected_sha": "abc"}
    )
    unsafe_content = _context("update_repository_content", {
        "path": "docs/file?ref=evil", "branch": "main",
        "content_sha256": "0" * 64,
    })
    assert verifier.inspect(unsafe_branch) is None
    assert verifier.inspect(unsafe_content) is None
    assert transport.calls == []


def test_application_composes_verifier_from_server_owned_github_config(monkeypatch):
    class AppConfig(Config):
        TESTING = True
        VOSCUS_DB_PATH = ":memory:"
        VOSCUS_POLICY_PATH = "policies/examples.yaml"
        VOSCUS_GITHUB_TOKEN = "server-owned-test-token"
        VOSCUS_GITHUB_ALLOWED_REPOSITORIES = REPOSITORY
        VOSCUS_RECOVERY_EVIDENCE_VERIFIER = None

    class ClosableTransport(FakeTransport):
        def close(self):
            self.closed = True

    transport = ClosableTransport()
    monkeypatch.setattr("voscus.app.HttpxTransport", lambda **_kwargs: transport)
    app = create_app(AppConfig)
    assert isinstance(
        app.config["VOSCUS_RECOVERY_EVIDENCE_VERIFIER"],
        GitHubEvidenceVerifier,
    )
    assert app.config["VOSCUS_GITHUB_RECOVERY_TRANSPORT"] is transport
