#!/usr/bin/env python
"""End-to-end demo of the Voscus GitHub gateway (Phase 1 extension).

An in-process agent performs governed GitHub operations through the gateway. The
agent holds no GitHub token; the gateway owns it, independently normalizes and
observes each request, evaluates it through the decision engine, and forwards it
only when authorized (ALLOW/WARN automatically, ESCALATE after operator approval,
BLOCK never). It returns the real upstream result.

A deterministic **fake HttpTransport** stands in for GitHub — no network is used —
so this demonstrates the real gateway forwarding and returning the upstream
response. One transport instance is created and closed (lifecycle ownership).

Run:  python examples/github_gateway_demo.py
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO_ROOT / "src"))

# pylint: disable=wrong-import-position
from voscus.agent_runtime import ApprovalWaiter, ExecutionRejectedError  # noqa: E402
from voscus.capabilities import ActorIdentity  # noqa: E402
from voscus.db.audit_hash import verify_audit_chain  # noqa: E402
from voscus.db.service import DatabaseService  # noqa: E402
from voscus.db.store import connect_db, initialize_db  # noqa: E402
from voscus.github_gateway import (  # noqa: E402
    CreatePullRequest,
    CreateRelease,
    DeleteBranch,
    GitHubCredential,
    GitHubGateway,
    GitHubGatewayConfig,
    MergePullRequest,
    TriggerWorkflow,
    UpdatePullRequest,
)
from voscus.transport.models import HttpRequest, HttpResponse  # noqa: E402
# pylint: enable=wrong-import-position

_GH_POLICY = str(_REPO_ROOT / "policies" / "github.yaml")
AGENT = ActorIdentity(actor_type="agent", actor_id="demo-agent")


class DemoTransport:
    """A deterministic fake HttpTransport (canned GitHub JSON; records calls)."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self._routes: dict[tuple[str, str], tuple[int, object]] = {}

    def route(self, method: str, fragment: str, status: int, body: object) -> "DemoTransport":
        self._routes[(method, fragment)] = (status, body)
        return self

    def send(self, request: HttpRequest) -> HttpResponse:
        self.calls.append((request.method, request.url))
        path = request.url.split("?", 1)[0]
        for (method, fragment), (status, body) in self._routes.items():
            if request.method == method and path.endswith(fragment):
                payload = json.dumps(body).encode() if body is not None else b""
                return HttpResponse(status_code=status,
                                    headers={"X-GitHub-Request-Id": "ghreq-demo"}, body=payload)
        if request.method == "GET" and path.endswith("/pulls"):
            return HttpResponse(status_code=200, headers={}, body=b"[]")
        if request.method == "GET" and path.endswith("/files") and "/pulls/" in path:
            return HttpResponse(status_code=200, headers={}, body=b"[]")
        return HttpResponse(status_code=404 if request.method == "GET" else 200,
                            headers={}, body=b'{"message":"Not Found"}')

    def close(self) -> None:  # lifecycle parity with HttpxTransport
        self._routes.clear()

    def called(self, method: str, fragment: str) -> bool:
        return any(m == method and fragment in url for m, url in self.calls)


def _operator_waiter(conn, db: DatabaseService, *, outcome: str) -> ApprovalWaiter:
    done = {"resolved": False}

    def operator_acts(_seconds: float) -> None:
        if done["resolved"]:
            return
        escalation_id = db.list_pending_approvals()[0]["escalation_id"]
        print(f"    [operator] resolving escalation {escalation_id} -> {outcome}")
        db.resolve_approval(approval_id=escalation_id, outcome=outcome,
                            reason=f"demo operator {outcome}", reviewed_by="operator-1",
                            # What the authenticated /approvals API records;
                            # authorization refuses self-asserted provenance.
                            identity_source="api_authenticated")
        done["resolved"] = True

    return ApprovalWaiter(conn, sleep=operator_acts)


def _print(label: str, result) -> None:
    print(f"  {label}: decision={result.decision} forwarded={result.forwarded} "
          f"status={result.github_status_code} github_request_id={result.github_request_id}")
    print(f"    action={result.action_id}  decision={result.decision_id}  "
          f"approval={result.approval_id}")
    print(f"    execution={result.execution_id}  capability={result.capability_id}")
    print(f"    execution_status="
          f"{result.execution_status.value if result.execution_status else None}  "
          f"github_result={result.github_result}")


def main() -> int:  # pylint: disable=too-many-locals,too-many-statements
    conn = connect_db(":memory:")
    initialize_db(conn)
    db = DatabaseService(conn)
    config = GitHubGatewayConfig.for_test(
        allowed_repositories=frozenset({"octocat/hello-world"}),
        protected_branches=frozenset({"main"}),
        allowed_workflows=frozenset({"deploy.yml", "ci.yml"}),
        policy_path=Path(_GH_POLICY),
    )
    owner, repo = "octocat", "hello-world"
    demo_head = "a" * 40
    correlated_workflow = (
        'name: Deploy to production\n'
        'run-name: "voscus:${{ inputs.voscus_correlation_id }}"\n'
        'on:\n  workflow_dispatch:\n    inputs:\n'
        '      voscus_correlation_id:\n        required: true\n        type: string\n'
    ).encode()
    transport = (DemoTransport()
                 .route("POST", "/pulls", 201, {"number": 42, "state": "open",
                        "html_url": "https://github.test/pull/42",
                        "head": {"sha": demo_head},
                        "base": {"ref": "dev"}, "draft": False})
                 .route("GET", "/pulls/42", 200, {"number": 42, "state": "open",
                        "mergeable": True, "draft": False, "head": {"sha": demo_head},
                        "base": {"ref": "dev"}})
                 .route("PATCH", "/pulls/42", 200, {"number": 42, "state": "open",
                        "html_url": "https://github.test/pull/42",
                        "head": {"sha": demo_head},
                        "base": {"ref": "dev"}})
                 .route("GET", "/pulls/7", 200, {"number": 7, "state": "open", "mergeable": True,
                        "draft": False, "head": {"sha": "abc", "repo": {
                            "full_name": "octocat/hello-world"}},
                        "base": {"ref": "main", "sha": "base-sha"}})
                 .route("PUT", "/pulls/7/merge", 200, {"merged": True, "sha": "merge_sha",
                        "message": "Pull Request successfully merged"})
                 .route("GET", "/branches/feature", 200, {"commit": {"sha": "f1"}})
                 .route("GET", "/repos/octocat/hello-world", 200, {"default_branch": "main"})
                 .route("DELETE", "/git/refs/heads/feature", 204, None)
                 .route("GET", "/contents/.github/workflows/deploy.yml", 200, {
                        "encoding": "base64",
                        "content": base64.b64encode(correlated_workflow).decode()})
                 .route("GET", "/workflows/deploy.yml", 200, {"name": "Deploy to production",
                        "state": "active"})
                 .route("POST", "/releases", 201, {"id": 900, "tag_name": "v3.0.0",
                        "html_url": "https://github.test/releases/v3.0.0", "draft": False,
                        "prerelease": False}))

    def gateway(*, outcome: str | None = None) -> GitHubGateway:
        waiter = _operator_waiter(conn, db, outcome=outcome) if outcome else None
        return GitHubGateway(conn, GitHubCredential.for_test(), transport, config=config,
                             waiter=waiter, executor_id="github-demo")

    try:
        print("=" * 72)
        print("1. Create pull request (WARN -> forwarded)")
        _print("create PR", gateway().execute(
            CreatePullRequest(owner=owner, repository=repo, title="Add feature",
                              head="feat", base="dev"),
            actor=AGENT, idempotency_key="demo-create-pr"))

        print("=" * 72)
        print("2. Update pull request title/body (forwarded)")
        _print("update PR", gateway().execute(
            UpdatePullRequest(owner=owner, repository=repo, pull_number=42,
                              title="Add feature (v2)", body="Updated description"),
            actor=AGENT, idempotency_key="demo-update-pr"))

        print("=" * 72)
        print("3. Merge into protected main - ESCALATES, operator REJECTS (never forwarded)")
        try:
            gateway(outcome="rejected").execute(
                MergePullRequest(owner=owner, repository=repo, pull_number=7,
                                 merge_method="squash", expected_head_sha="abc"),
                actor=AGENT, idempotency_key="demo-merge-rejected")
            print("  ERROR: the merge should not have executed")
        except ExecutionRejectedError as exc:
            print(f"  blocked: {exc.code}  merge endpoint called: "
                  f"{transport.called('PUT', '/pulls/7/merge')}")

        print("=" * 72)
        print("4. Approved merge into main (head SHA revalidated -> forwarded)")
        _print("merge PR", gateway(outcome="approved").execute(
            MergePullRequest(owner=owner, repository=repo, pull_number=7,
                             merge_method="squash", expected_head_sha="abc"),
            actor=AGENT, idempotency_key="demo-merge-approved"))

        print("=" * 72)
        print("5. Delete feature branch - ESCALATES, operator APPROVES (deleted + verified)")
        _print("delete branch", gateway(outcome="approved").execute(
            DeleteBranch(owner=owner, repository=repo, branch="feature", expected_sha="f1"),
            actor=AGENT, idempotency_key="demo-delete"))

        print("=" * 72)
        print("6. Trigger production workflow - ESCALATES, operator REJECTS (no forward)")
        try:
            gateway(outcome="rejected").execute(
                TriggerWorkflow(owner=owner, repository=repo, workflow_id="deploy.yml",
                                ref="main", inputs={"environment": "production"}),
                actor=AGENT, idempotency_key="demo-workflow")
            print("  ERROR: the workflow should not have dispatched")
        except ExecutionRejectedError as exc:
            print(f"  blocked: {exc.code}  dispatch called: "
                  f"{transport.called('POST', '/workflows/deploy.yml/dispatches')}")

        print("=" * 72)
        print("7. Create public release - ESCALATES, operator APPROVES (real release object)")
        _print("create release", gateway(outcome="approved").execute(
            CreateRelease(owner=owner, repository=repo, tag_name="v3.0.0",
                          target_commitish="main"),
            actor=AGENT, idempotency_key="demo-release"))

        print("=" * 72)
        print("Audit trail")
        conn.commit()
        verification = verify_audit_chain(conn)
        counts: dict[str, int] = {}
        for (event_type,) in conn.execute("SELECT event_type FROM audit_log").fetchall():
            counts[event_type] = counts.get(event_type, 0) + 1
        for event_type in sorted(counts):
            print(f"    {event_type:<40} x{counts[event_type]}")
        print(f"  hash chain valid: {verification.valid} ({verification.checked_count} events)")
        decisions = conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
        executions = conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0]
        print(f"  persisted decisions: {decisions}   executions: {executions} "
              "(rejected escalations created a decision but no execution)")
        return 0 if verification.valid else 1
    finally:
        transport.close()
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
