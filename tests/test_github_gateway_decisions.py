"""Decision behavior + per-operation matrices for the GitHub gateway."""

from __future__ import annotations

import json

import pytest

from voscus.agent_runtime import ExecutionRejectedError
from voscus.domain_model.enums import ExecutionStatus
from voscus.github_gateway import (
    CreatePullRequest,
    CreateRelease,
    DeleteBranch,
    MergePullRequest,
    TriggerWorkflow,
    UpdatePullRequest,
    UpdateRepositoryContent,
)
from voscus.github_gateway.errors import (
    ContentTooLargeError,
    ExpectedShaRequiredError,
    GitHubConflictError,
    InvalidRequestError,
    GitHubValidationError,
    PreflightStaleError,
    UnsupportedOperationError,
)
from tests.github_gateway_support import (
    ACTOR,
    FakeTransport,
    branch_json,
    make_gateway,
    make_services,
    new_conn,
    pr_json,
    resolving_waiter,
)

_O, _R = "octocat", "hello-world"
_KEY = "idem-key"


def _run(request, transport, *, outcome=None):
    conn = new_conn()
    db, _ex = make_services(conn)
    waiter = resolving_waiter(conn, db, outcome=outcome) if outcome else None
    gateway = make_gateway(conn, transport, waiter=waiter)
    return gateway.execute(request, actor=ACTOR, idempotency_key=_KEY)


# --- create / update PR ------------------------------------------------------

def test_create_pr_warn_forwards():
    transport = FakeTransport().route("POST", "/pulls", 201, pr_json(number=42, base="dev"))
    result = _run(CreatePullRequest(owner=_O, repository=_R, title="t", head="feat", base="dev"),
                  transport)
    assert result.decision == "WARN"
    assert result.forwarded is True
    assert result.github_status_code == 201
    assert result.github_result.number == 42
    assert result.execution_status is ExecutionStatus.SUCCEEDED
    assert transport.called("POST", "/pulls")


def test_update_pr_base_change_escalates_rejected_not_forwarded():
    transport = FakeTransport().route("GET", "/pulls/3", 200, pr_json(number=3))
    with pytest.raises(ExecutionRejectedError):
        _run(UpdatePullRequest(owner=_O, repository=_R, pull_number=3, base="release"),
             transport, outcome="rejected")
    assert not transport.called("PATCH", "/pulls/3")


# --- merge PR ----------------------------------------------------------------

def test_merge_protected_approved_forwards():
    transport = (FakeTransport()
                 .route("GET", "/pulls/7", 200, pr_json(number=7, head="abc", base="main"))
                 .route("PUT", "/pulls/7/merge", 200, {"merged": True, "sha": "m1", "message": "ok"}))
    result = _run(MergePullRequest(owner=_O, repository=_R, pull_number=7, merge_method="squash",
                                   expected_head_sha="abc"), transport, outcome="approved")
    assert result.decision == "ESCALATE"
    assert result.forwarded is True
    assert result.github_result.merged is True
    assert result.approval_id is not None


def test_merge_protected_rejected_not_forwarded():
    transport = FakeTransport().route("GET", "/pulls/7", 200, pr_json(number=7, head="abc", base="main"))
    with pytest.raises(ExecutionRejectedError):
        _run(MergePullRequest(owner=_O, repository=_R, pull_number=7, merge_method="squash",
                              expected_head_sha="abc"), transport, outcome="rejected")
    assert not transport.called("PUT", "/pulls/7/merge")


def test_merge_stale_head_sha_never_forwards():
    # observed head is "live999" but caller expects "abc" -> lease broken -> stale
    transport = (FakeTransport()
                 .route("GET", "/pulls/8", 200, pr_json(number=8, head="live999", base="dev"))
                 .route("PUT", "/pulls/8/merge", 200, {"merged": True}))
    with pytest.raises(PreflightStaleError):
        _run(MergePullRequest(owner=_O, repository=_R, pull_number=8, merge_method="merge",
                              expected_head_sha="abc"), transport)
    assert not transport.called("PUT", "/pulls/8/merge")


def test_merge_conflict_status_preserved():
    transport = (FakeTransport()
                 .route("GET", "/pulls/9", 200, pr_json(number=9, head="abc", base="dev"))
                 .route("PUT", "/pulls/9/merge", 409, {"message": "Head branch was modified"}))
    with pytest.raises(GitHubConflictError) as excinfo:
        _run(MergePullRequest(owner=_O, repository=_R, pull_number=9, merge_method="squash",
                              expected_head_sha="abc"), transport)
    assert excinfo.value.status_code == 409
    assert excinfo.value.github_message == "Head branch was modified"


# --- delete branch -----------------------------------------------------------

def test_delete_default_branch_blocks():
    transport = (FakeTransport()
                 .route("GET", "/branches/main", 200, branch_json("s1"))
                 .route("GET", "/repos/octocat/hello-world", 200, {"default_branch": "main"}))
    result = _run(DeleteBranch(owner=_O, repository=_R, branch="main", expected_sha="s1"), transport)
    assert result.decision == "BLOCK"
    assert result.forwarded is False
    assert result.execution_id is None and result.capability_id is None
    assert not transport.called("DELETE", "/git/refs/")


def test_delete_ordinary_branch_approved_forwards():
    transport = (FakeTransport()
                 .route("GET", "/branches/feature", 200, branch_json("f1"))
                 .route("GET", "/repos/octocat/hello-world", 200, {"default_branch": "main"})
                 .route("DELETE", "/git/refs/heads/feature", 204, None))
    result = _run(DeleteBranch(owner=_O, repository=_R, branch="feature", expected_sha="f1"),
                  transport, outcome="approved")
    assert result.decision == "ESCALATE"
    assert result.forwarded is True
    assert result.github_result.deleted is True


def test_delete_stale_sha_never_forwards():
    transport = (FakeTransport()
                 .route("GET", "/branches/feature", 200, branch_json("moved"))
                 .route("GET", "/repos/octocat/hello-world", 200, {"default_branch": "main"})
                 .route("DELETE", "/git/refs/heads/feature", 204, None))
    with pytest.raises(PreflightStaleError):
        _run(DeleteBranch(owner=_O, repository=_R, branch="feature", expected_sha="f1"),
             transport, outcome="approved")
    assert not transport.called("DELETE", "/git/refs/heads/feature")


# --- content -----------------------------------------------------------------

def test_content_create_feature_warns_forwards():
    transport = FakeTransport().route("PUT", "/contents/docs/x.md", 201,
                                      {"commit": {"sha": "c1"}, "content": {"sha": "b1", "path": "docs/x.md"}})
    result = _run(UpdateRepositoryContent(owner=_O, repository=_R, path="docs/x.md", branch="dev",
                                          message="m", content=b"hello"), transport)
    assert result.decision == "WARN"
    assert result.forwarded is True
    assert result.github_result.commit_sha == "c1"


def test_content_overwrite_requires_expected_sha():
    transport = FakeTransport().route("GET", "/contents/docs/x.md", 200, {"sha": "existing"})
    with pytest.raises(ExpectedShaRequiredError):
        _run(UpdateRepositoryContent(owner=_O, repository=_R, path="docs/x.md", branch="dev",
                                     message="m", content=b"hi", expected_sha=None), transport)


def test_content_stale_sha_never_forwards():
    transport = (FakeTransport()
                 .route("GET", "/contents/docs/x.md", 200, {"sha": "c" * 40})
                 .route("PUT", "/contents/docs/x.md", 200, {"commit": {"sha": "c"}}))
    with pytest.raises(PreflightStaleError):
        _run(UpdateRepositoryContent(owner=_O, repository=_R, path="docs/x.md", branch="dev",
                                     message="m", content=b"hi", expected_sha="0" * 40),
             transport)
    assert not transport.called("PUT", "/contents/docs/x.md")


def test_content_expected_sha_must_be_a_git_object_id():
    """A precondition the recovery verifier will later re-check must be real.

    ``expected_sha`` is compared against a blob SHA read back from the provider
    during recovery, so a value that could never be one is a malformed request,
    not a stale one.
    """
    transport = (FakeTransport()
                 .route("GET", "/contents/docs/x.md", 200, {"sha": "c" * 40})
                 .route("PUT", "/contents/docs/x.md", 200, {"commit": {"sha": "c"}}))
    with pytest.raises(InvalidRequestError):
        _run(UpdateRepositoryContent(owner=_O, repository=_R, path="docs/x.md", branch="dev",
                                     message="m", content=b"hi", expected_sha="old"),
             transport)
    assert not transport.called("PUT", "/contents/docs/x.md")


def test_content_message_may_not_carry_the_reserved_trailer():
    """The correlation trailer is server-owned, like the workflow input."""
    transport = (FakeTransport()
                 .route("GET", "/contents/docs/x.md", 404, {"message": "Not Found"})
                 .route("PUT", "/contents/docs/x.md", 200, {"commit": {"sha": "c"}}))
    with pytest.raises(InvalidRequestError):
        _run(UpdateRepositoryContent(
            owner=_O, repository=_R, path="docs/x.md", branch="dev",
            message="subject\n\nvoscus-operation-id: forged", content=b"hi",
        ), transport)
    assert not transport.called("PUT", "/contents/docs/x.md")


def test_content_protected_branch_escalates():
    transport = FakeTransport()  # content path absent (new file) on protected main
    with pytest.raises(ExecutionRejectedError):
        _run(UpdateRepositoryContent(owner=_O, repository=_R, path="docs/x.md", branch="main",
                                     message="m", content=b"hi"), transport, outcome="rejected")


def test_content_too_large_rejected():
    transport = FakeTransport()
    with pytest.raises(ContentTooLargeError):
        _run(UpdateRepositoryContent(owner=_O, repository=_R, path="big.bin", branch="dev",
                                     message="m", content=b"x" * 2_000_000), transport)


# --- workflow ----------------------------------------------------------------

def test_workflow_known_warns_forwards():
    transport = (FakeTransport()
                 .route("GET", "/actions/workflows/ci.yml", 200, {"name": "CI", "state": "active"})
                 .route("POST", "/workflows/ci.yml/dispatches", 200,
                        {"workflow_run_id": 88,
                         "run_url": "https://api.github.com/repos/o/r/actions/runs/88"}))
    result = _run(TriggerWorkflow(owner=_O, repository=_R, workflow_id="ci.yml", ref="dev",
                                  inputs={"suite": "unit"}), transport)
    assert result.decision == "WARN"
    assert result.forwarded is True
    assert result.github_result.dispatched is True
    assert result.github_result.workflow_run_id == 88
    dispatch = next(
        request for request in transport.requests if request.method == "POST"
    )
    body = json.loads(dispatch.body)
    assert body["inputs"]["suite"] == "unit"
    correlation = body["inputs"]["voscus_correlation_id"]
    assert correlation.startswith("vc_") and len(correlation) == 67


def test_workflow_not_allowlisted_rejected():
    transport = FakeTransport()
    with pytest.raises(UnsupportedOperationError):
        _run(TriggerWorkflow(owner=_O, repository=_R, workflow_id="secret.yml", ref="dev", inputs={}),
             transport)


def test_workflow_production_escalates():
    transport = FakeTransport().route("GET", "/actions/workflows/deploy.yml", 200,
                                      {"name": "Deploy to production", "state": "active"})
    with pytest.raises(ExecutionRejectedError):
        _run(TriggerWorkflow(owner=_O, repository=_R, workflow_id="deploy.yml", ref="main",
                             inputs={"env": "prod"}), transport, outcome="rejected")


def test_workflow_unknown_input_surfaces_github_422():
    transport = (FakeTransport()
                 .route("GET", "/actions/workflows/ci.yml", 200, {"name": "CI", "state": "active"})
                 .route("POST", "/workflows/ci.yml/dispatches", 422,
                        {"message": "Unexpected inputs provided"}))
    with pytest.raises(GitHubValidationError) as excinfo:
        _run(TriggerWorkflow(owner=_O, repository=_R, workflow_id="ci.yml", ref="dev",
                             inputs={"bogus": "1"}), transport)
    assert excinfo.value.status_code == 422


# --- release -----------------------------------------------------------------

def test_release_draft_warns_forwards():
    transport = FakeTransport().route("POST", "/releases", 201,
                                      {"id": 1, "tag_name": "v1.2.3", "html_url": "u",
                                       "draft": True, "prerelease": False})
    result = _run(CreateRelease(owner=_O, repository=_R, tag_name="v1.2.3", target_commitish="main",
                                draft=True), transport)
    assert result.decision == "WARN"
    assert result.forwarded is True
    assert result.github_result.tag_name == "v1.2.3"


def test_release_public_escalates_approved_forwards():
    transport = FakeTransport().route("POST", "/releases", 201,
                                      {"id": 2, "tag_name": "v2.0.0", "html_url": "u",
                                       "draft": False, "prerelease": False})
    result = _run(CreateRelease(owner=_O, repository=_R, tag_name="v2.0.0", target_commitish="main"),
                  transport, outcome="approved")
    assert result.decision == "ESCALATE"
    assert result.forwarded is True


def test_release_duplicate_rejected():
    transport = FakeTransport().route("GET", "/releases/tags/v3.0.0", 200, {"id": 9})
    with pytest.raises(UnsupportedOperationError):
        _run(CreateRelease(owner=_O, repository=_R, tag_name="v3.0.0", target_commitish="main"),
             transport)
