"""Shared helpers for GitHub gateway tests.

A scripted fake ``HttpTransport`` (no network — canned GitHub JSON keyed by
method+path fragment, recording every call), plus builders for a gateway over an
in-memory DB and deterministic approval waiters.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

from voscus.agent_runtime import ApprovalWaiter
from voscus.capabilities import ActorIdentity
from voscus.db.execution_service import ExecutionService
from voscus.db.service import DatabaseService
from voscus.db.store import connect_db, initialize_db
from voscus.github_gateway import GitHubCredential, GitHubGateway, GitHubGatewayConfig
from voscus.transport.models import HttpRequest, HttpResponse

ACTOR = ActorIdentity(actor_type="agent", actor_id="agent-1")
APPROVER = ActorIdentity(actor_type="human", actor_id="approver-1")
TEST_TOKEN = "ghp_test_token_not_a_real_credential"  # nosec B105 - matches GitHubCredential.for_test


class FakeTransport:
    """Serves canned responses keyed by (method, url-fragment); records all calls."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.requests: list[HttpRequest] = []
        self._routes: dict[tuple[str, str], tuple[int, object]] = {}
        self._query_routes: dict[tuple[str, str], tuple[int, object]] = {}
        self._sequences: dict[tuple[str, str], list[tuple[int, object]]] = {}
        self._default_get = (404, {"message": "Not Found"})

    def route(self, method: str, fragment: str, status: int, body: object) -> "FakeTransport":
        self._routes[(method, fragment)] = (status, body)
        return self

    def route_query(
        self, method: str, suffix: str, status: int, body: object,
    ) -> "FakeTransport":
        """Route by a URL suffix including its query string."""
        self._query_routes[(method, suffix)] = (status, body)
        return self

    def route_sequence(
        self, method: str, fragment: str, *responses: tuple[int, object],
    ) -> "FakeTransport":
        """Return ordered responses for repeated calls to one endpoint fragment."""
        self._sequences[(method, fragment)] = list(responses)
        return self

    def send(self, request: HttpRequest) -> HttpResponse:
        self.requests.append(request)
        self.calls.append((request.method, request.url))
        path = request.url.split("?", 1)[0]
        for (method, suffix), response in self._query_routes.items():
            if request.method == method and request.url.endswith(suffix):
                return self._response(*response)
        for (method, fragment), responses in self._sequences.items():
            if request.method == method and path.endswith(fragment) and responses:
                return self._response(*responses.pop(0))
        for (method, fragment), (status, body) in self._routes.items():
            if request.method == method and path.endswith(fragment):
                return self._response(status, body)
        if request.method == "GET" and path.endswith("/pulls"):
            return self._response(200, [])
        if request.method == "GET" and path.endswith("/files") and "/pulls/" in path:
            return self._response(200, [])
        if request.method == "GET" and "/contents/.github/workflows/" in path:
            return self._response(200, correlated_workflow_content())
        if request.method == "GET":
            return self._response(*self._default_get)
        return self._response(200, {})

    def called(self, method: str, fragment: str) -> bool:
        return any(m == method and fragment in url for m, url in self.calls)

    @staticmethod
    def _response(status: int, body: object) -> HttpResponse:
        payload = json.dumps(body).encode("utf-8") if body is not None else b""
        return HttpResponse(
            status_code=status, headers={"X-GitHub-Request-Id": "gh_req_test"}, body=payload
        )


def new_conn(path: str = ":memory:"):
    conn = connect_db(path)
    initialize_db(conn)
    return conn


def make_config(**overrides) -> GitHubGatewayConfig:
    params = {
        "allowed_repositories": frozenset({"octocat/hello-world"}),
        "protected_branches": frozenset({"main"}),
        "allowed_workflows": frozenset({"deploy.yml", "ci.yml"}),
        "policy_path": Path("policies/github.yaml"),
    }
    params.update(overrides)
    return GitHubGatewayConfig.for_test(**params)


def make_gateway(
    conn, transport, *, config=None, waiter=None, registry=None, **kwargs,
) -> GitHubGateway:
    return GitHubGateway(
        conn, GitHubCredential.for_test(), transport,
        config=config or make_config(), waiter=waiter, registry=registry, **kwargs,
    )


def resolving_waiter(conn, db: DatabaseService, *, outcome: str) -> ApprovalWaiter:
    """Waiter whose sleep resolves the single pending approval once (operator)."""
    state = {"resolved": False}

    def sleep(_seconds: float) -> None:
        if state["resolved"]:
            return
        pending = db.list_pending_approvals()
        assert pending, "no pending approval to resolve"
        db.resolve_approval(
            approval_id=pending[0]["escalation_id"], outcome=outcome,
            reason="operator decision", reviewed_by="approver-1",
            # Mirrors the authenticated operator API. Authorization refuses
            # cli_self_asserted / api_self_asserted, so a fixture that used the
            # default would be approving through a path no execution may use.
            identity_source="api_authenticated",
        )
        state["resolved"] = True

    return ApprovalWaiter(conn, sleep=sleep)


def make_services(conn):
    return DatabaseService(conn), ExecutionService(conn)


def audit_metadata_blob(conn) -> str:
    rows = conn.execute("SELECT metadata_json FROM audit_log").fetchall()
    return "\n".join(r[0] or "" for r in rows)


def event_types(conn) -> list[str]:
    return [r[0] for r in conn.execute("SELECT event_type FROM audit_log ORDER BY rowid").fetchall()]


# --- canned GitHub objects ---------------------------------------------------

# A well-formed Git object id. The gateway now refuses to update a pull
# request whose head it cannot read as one, so a fixture head has to look
# like a real commit rather than a placeholder.
HEAD_SHA = "a1b2c3d4" * 5


def pr_json(number=7, *, state="open", mergeable=True, draft=False,
            head=HEAD_SHA, base="main", base_sha=None, head_repository="octocat/hello-world"):
    return {"number": number, "state": state, "mergeable": mergeable, "draft": draft,
            "html_url": f"https://github.test/pull/{number}",
            "head": {"sha": head, "repo": {"full_name": head_repository}},
            "base": {"ref": base, "sha": base_sha}}


def branch_json(sha="s1"):
    return {"commit": {"sha": sha}}


def correlated_workflow_content() -> dict[str, str]:
    workflow = (
        'name: Correlated CI\n'
        'run-name: "voscus:${{ inputs.voscus_correlation_id }}"\n'
        'on:\n'
        '  workflow_dispatch:\n'
        '    inputs:\n'
        '      voscus_correlation_id:\n'
        '        required: true\n'
        '        type: string\n'
        'jobs:\n'
        '  proof:\n'
        '    runs-on: ubuntu-latest\n'
        '    steps:\n'
        '      - run: echo ok\n'
    ).encode("utf-8")
    return {
        "encoding": "base64",
        "content": base64.b64encode(workflow).decode("ascii"),
        "sha": "workflow-blob-sha",
    }
