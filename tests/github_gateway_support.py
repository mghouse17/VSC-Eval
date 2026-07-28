"""Shared helpers for GitHub gateway tests.

A scripted fake ``HttpTransport`` (no network — canned GitHub JSON keyed by
method+path fragment, recording every call), plus builders for a gateway over an
in-memory DB and deterministic approval waiters.
"""

from __future__ import annotations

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
        self._routes: dict[tuple[str, str], tuple[int, object]] = {}
        self._default_get = (404, {"message": "Not Found"})

    def route(self, method: str, fragment: str, status: int, body: object) -> "FakeTransport":
        self._routes[(method, fragment)] = (status, body)
        return self

    def send(self, request: HttpRequest) -> HttpResponse:
        self.calls.append((request.method, request.url))
        path = request.url.split("?", 1)[0]
        for (method, fragment), (status, body) in self._routes.items():
            if request.method == method and path.endswith(fragment):
                return self._response(status, body)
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


def new_conn():
    conn = connect_db(":memory:")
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


def make_gateway(conn, transport, *, config=None, waiter=None, registry=None) -> GitHubGateway:
    return GitHubGateway(
        conn, GitHubCredential.for_test(), transport,
        config=config or make_config(), waiter=waiter, registry=registry,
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

def pr_json(number=7, *, state="open", mergeable=True, draft=False, head="abc", base="main"):
    return {"number": number, "state": state, "mergeable": mergeable, "draft": draft,
            "html_url": f"https://github.test/pull/{number}",
            "head": {"sha": head}, "base": {"ref": base}}


def branch_json(sha="s1"):
    return {"commit": {"sha": sha}}
