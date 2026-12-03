"""Production-shaped edit/test/stage/commit/push/PR rehearsal over real HTTP."""

# Integration scenarios intentionally retain their complete environment and
# evidence assertions in one function for readable failure-boundary proofs.
# pylint: disable=too-many-locals

from __future__ import annotations

import json
import sqlite3
import sys
import threading
from concurrent.futures import ThreadPoolExecutor  # pylint: disable=no-name-in-module
from pathlib import Path

import pytest
from flask import jsonify, request as flask_request
from werkzeug.serving import make_server

from scripts import production_agent_workflow as workflow
from tests.github_gateway_support import FakeTransport, make_config, pr_json
from tests.guarded_git_support import git, make_repo, remote_oid
from tests.project_provisioning import provision_project
from voscus.app import create_app
from voscus.config import Config
from voscus.db.lifecycle_service import SessionRunLifecycleService
from voscus.github_gateway import GitHubCredential, GitHubGateway
from voscus.github_gateway import idempotency as github_idempotency
from voscus.github_gateway.client import GitHubClient
from voscus.github_gateway.recovery import GitHubEvidenceVerifier
from voscus.guarded_git import GuardedGit, GuardedGitConfig
from voscus.transport.models import HttpResponse
from voscus_sdk import (
    VoscusApprovalPendingError, VoscusOperatorClient, VoscusServerError,
)

pytestmark = pytest.mark.integration

AGENT_KEY = "production-agent-key"
OPERATOR_KEY = "production-operator-key"


class FaultInjectingLifecycleService(SessionRunLifecycleService):
    """Inject bounded persistence failures without changing production code."""

    def __init__(self, connection, faults) -> None:
        super().__init__(connection)
        self._faults = faults

    def start_session(self, *args, **kwargs):
        with self._faults["lock"]:
            fail = self._faults["database_start_session"] > 0
            if fail:
                self._faults["database_start_session"] -= 1
        if fail:
            raise sqlite3.OperationalError("injected temporary database outage")
        return super().start_session(*args, **kwargs)


class StatefulGitHubTransport(FakeTransport):
    """Model GitHub branch/PR reads from the real local bare remote."""

    def __init__(self, bare: Path) -> None:
        super().__init__()
        self._bare = bare
        self._pull_request = None
        self._lock = threading.Lock()
        self.fail_next_branch_read = False

    def send(self, request):
        self.calls.append((request.method, request.url))
        if request.method == "GET" and "/branches/" in request.url:
            with self._lock:
                fail = self.fail_next_branch_read
                self.fail_next_branch_read = False
            if fail:
                return self._response(503, {"message": "Service Unavailable"})
            sha = remote_oid(self._bare, f"refs/heads/{workflow.DISPOSABLE_BRANCH}")
            status, body = (200, {"commit": {"sha": sha}}) if sha else (404, {})
            return self._response(status, body)
        if request.method == "GET" and "/pulls?" in request.url:
            with self._lock:
                pulls = [] if self._pull_request is None else [self._pull_request]
            return self._response(200, pulls)
        if request.method == "GET" and request.url.endswith("/pulls/17"):
            with self._lock:
                pull = self._pull_request
            return self._response(200, pull) if pull is not None else self._response(404, {})
        if request.method == "POST" and request.url.endswith("/pulls"):
            sha = remote_oid(self._bare, f"refs/heads/{workflow.DISPOSABLE_BRANCH}")
            payload = json.loads(request.body or b"{}")
            pull = {
                **pr_json(number=17, base="main", head=sha),
                "title": payload.get("title"), "body": payload.get("body"),
                "draft": payload.get("draft", False),
                "head": {
                    "sha": sha, "ref": payload.get("head"),
                    "label": f"owner:{payload.get('head')}",
                },
            }
            with self._lock:
                self._pull_request = pull
            return self._response(201, pull)
        return HttpResponse(
            status_code=404, headers={"X-GitHub-Request-Id": "gh_req_test"},
            body=json.dumps({"message": "Not Found"}).encode(),
        )


def _start_server(tmp_path: Path, work: Path, bare: Path, *, project_key: str):
    db_path = tmp_path / "production-workflow.db"

    class LiveConfig(Config):
        """Isolated production-shaped server configuration."""

        TESTING = True
        VOSCUS_AGENT_KEYS = {AGENT_KEY: "production-agent"}
        VOSCUS_OPERATOR_KEYS = {OPERATOR_KEY: "release-operator"}
        VOSCUS_ADMIN_KEY = None
        VOSCUS_DB_PATH = str(db_path)
        VOSCUS_POLICY_PATH = "policies/examples.yaml"
        VOSCUS_WORKSPACE_ROOT = str(work)
        VOSCUS_SHELL_HMAC_KEY = "h" * 32

    holder = {}
    faults = {
        "lock": threading.Lock(),
        "database_start_session": 0,
        "lose_run_create_response": 0,
    }
    ready = threading.Event()

    def serve():
        app = create_app(LiveConfig)
        conn = app.config["VOSCUS_DB_SERVICE"].connection
        app.config["VOSCUS_LIFECYCLE_SERVICE"] = FaultInjectingLifecycleService(
            conn, faults,
        )

        @app.after_request
        def inject_lost_run_response(response):
            is_created_run = (
                flask_request.method == "POST"
                and flask_request.path.endswith("/runs")
                and response.status_code == 201
            )
            with faults["lock"]:
                fail = is_created_run and faults["lose_run_create_response"] > 0
                if fail:
                    faults["lose_run_create_response"] -= 1
            if not fail:
                return response
            unavailable = jsonify({
                "error": {
                    "code": "injected_api_response_outage",
                    "message": "Injected response outage after durable commit",
                }
            })
            unavailable.status_code = 503
            return unavailable
        app.config["VOSCUS_GUARDED_GIT"] = GuardedGit(
            conn, config=GuardedGitConfig.for_workspace(str(work)),
        )
        transport = StatefulGitHubTransport(bare)
        gateway_config = make_config(
            allowed_repositories=frozenset({
                f"owner/{workflow.DISPOSABLE_REPOSITORY}"
            }),
            protected_branches=frozenset({"main"}),
        )
        credential = GitHubCredential.for_test()
        app.config["VOSCUS_GITHUB_GATEWAY"] = GitHubGateway(
            conn, credential, transport, config=gateway_config,
        )
        app.config["VOSCUS_RECOVERY_EVIDENCE_VERIFIER"] = GitHubEvidenceVerifier(
            GitHubClient(credential, transport, gateway_config), gateway_config,
        )
        server = make_server("127.0.0.1", 0, app, threaded=False)
        holder.update(server=server, port=server.server_port, app=app,
                      transport=transport, faults=faults)
        ready.set()
        server.serve_forever()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    assert ready.wait(15)
    # Phase 2 requires the Project to exist before the workflow presents its
    # key. Written on a caller-thread connection: the server thread's
    # connection is thread-affine.
    provisioning = sqlite3.connect(str(db_path), timeout=30)
    provisioning.row_factory = sqlite3.Row
    try:
        provision_project(
            provisioning, project_key=project_key, agent_ids=("production-agent",),
        )
    finally:
        provisioning.close()
    return holder, thread, db_path


def _approve_workflow_gates(values, monkeypatch, *, key_prefix):
    with pytest.raises(VoscusApprovalPendingError) as shell_pending:
        workflow.main()
    with VoscusOperatorClient(
        operator_key=OPERATOR_KEY, base_url=values["VOSCUS_API_URL"],
        default_project_id=values["VOSCUS_PROJECT_ID"], max_retries=0,
    ) as operator:
        operator.approvals.approve(
            shell_pending.value.approval_id, reason="production failure proof shell",
            idempotency_key=f"{key_prefix}-approve-shell",
        )
    monkeypatch.setenv("VOSCUS_SHELL_APPROVAL_ID", shell_pending.value.approval_id)
    with pytest.raises(VoscusApprovalPendingError) as stage_pending:
        workflow.main()
    with VoscusOperatorClient(
        operator_key=OPERATOR_KEY, base_url=values["VOSCUS_API_URL"],
        default_project_id=values["VOSCUS_PROJECT_ID"], max_retries=0,
    ) as operator:
        operator.approvals.approve(
            stage_pending.value.approval_id, reason="production failure proof stage",
            idempotency_key=f"{key_prefix}-approve-stage",
        )
    monkeypatch.setenv("VOSCUS_STAGE_APPROVAL_ID", stage_pending.value.approval_id)


def test_complete_production_workflow_rehearsal(tmp_path, monkeypatch, capsys):
    work, bare = make_repo(tmp_path)
    git(work, "checkout", "-q", "-b", workflow.DISPOSABLE_BRANCH)
    holder, thread, db_path = _start_server(
        tmp_path, work, bare, project_key="production-project",
    )
    key_file = tmp_path / "agent-key"
    key_file.write_text(AGENT_KEY, encoding="utf-8")
    values = {
        "VOSCUS_API_URL": f"http://127.0.0.1:{holder['port']}",
        "VOSCUS_PROJECT_ID": "production-project",
        "VOSCUS_AGENT_API_KEY_FILE": str(key_file),
        "VOSCUS_WORKFLOW_GITHUB_OWNER": "owner",
        "VOSCUS_WORKFLOW_GITHUB_REPOSITORY": workflow.DISPOSABLE_REPOSITORY,
        "VOSCUS_WORKFLOW_BRANCH": workflow.DISPOSABLE_BRANCH,
        "VOSCUS_WORKFLOW_DISPOSABLE_CONFIRMATION": workflow.DISPOSABLE_CONFIRMATION,
        "VOSCUS_WORKFLOW_PYTHON_EXECUTABLE": sys.executable,
        "VOSCUS_WORKFLOW_KEY_PREFIX": "live-production-rehearsal",
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)

    try:
        with pytest.raises(VoscusApprovalPendingError) as shell_pending:
            workflow.main()
        with VoscusOperatorClient(
            operator_key=OPERATOR_KEY, base_url=values["VOSCUS_API_URL"],
            default_project_id="production-project", max_retries=0,
        ) as operator:
            operator.approvals.approve(
                shell_pending.value.approval_id, reason="rehearsal shell approval",
                idempotency_key="approve-shell",
            )
        monkeypatch.setenv(
            "VOSCUS_SHELL_APPROVAL_ID", shell_pending.value.approval_id,
        )
        with pytest.raises(VoscusApprovalPendingError) as stage_pending:
            workflow.main()
        with VoscusOperatorClient(
            operator_key=OPERATOR_KEY, base_url=values["VOSCUS_API_URL"],
            default_project_id="production-project", max_retries=0,
        ) as operator:
            operator.approvals.approve(
                stage_pending.value.approval_id, reason="rehearsal stage approval",
                idempotency_key="approve-stage",
            )
        monkeypatch.setenv(
            "VOSCUS_STAGE_APPROVAL_ID", stage_pending.value.approval_id,
        )
        assert workflow.main() == 0
    finally:
        holder["server"].shutdown()
        thread.join(5)

    output = capsys.readouterr().out
    assert '"stage": "completed"' in output
    assert remote_oid(bare, f"refs/heads/{workflow.DISPOSABLE_BRANCH}") == git(
        work, "rev-parse", "HEAD"
    ).strip()
    assert sum(1 for method, url in holder["transport"].calls
               if method == "POST" and url.endswith("/pulls")) == 1

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    run = conn.execute(
        "SELECT run_id, session_id, status FROM runs WHERE objective LIKE 'edit,%'"
    ).fetchone()
    assert run is not None and run["status"] == "succeeded"
    linked = conn.execute(
        "SELECT COUNT(*) FROM executions WHERE run_id = ? AND session_id = ? "
        "AND status = 'succeeded'", (run["run_id"], run["session_id"]),
    ).fetchone()[0]
    # Six mutation/test/provider executions plus one fresh readback. Resumed
    # attempts replay persisted mutation envelopes and do not reassess the read.
    assert linked == 7
    assert conn.execute(
        "SELECT COUNT(*) FROM escalations WHERE reviewer = 'release-operator' "
        "AND identity_source = 'api_authenticated'"
    ).fetchone()[0] == 2
    conn.close()


def test_rejected_production_workflow_stops_before_shell_git_or_github(
    tmp_path, monkeypatch, capsys,
):
    work, bare = make_repo(tmp_path)
    git(work, "checkout", "-q", "-b", workflow.DISPOSABLE_BRANCH)
    holder, thread, db_path = _start_server(
        tmp_path, work, bare, project_key="production-rejection-project",
    )
    key_file = tmp_path / "agent-key"
    key_file.write_text(AGENT_KEY, encoding="utf-8")
    values = {
        "VOSCUS_API_URL": f"http://127.0.0.1:{holder['port']}",
        "VOSCUS_PROJECT_ID": "production-rejection-project",
        "VOSCUS_AGENT_API_KEY_FILE": str(key_file),
        "VOSCUS_WORKFLOW_GITHUB_OWNER": "owner",
        "VOSCUS_WORKFLOW_GITHUB_REPOSITORY": workflow.DISPOSABLE_REPOSITORY,
        "VOSCUS_WORKFLOW_BRANCH": workflow.DISPOSABLE_BRANCH,
        "VOSCUS_WORKFLOW_DISPOSABLE_CONFIRMATION": workflow.DISPOSABLE_CONFIRMATION,
        "VOSCUS_WORKFLOW_PYTHON_EXECUTABLE": sys.executable,
        "VOSCUS_WORKFLOW_KEY_PREFIX": "live-production-rejection",
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)

    try:
        with pytest.raises(VoscusApprovalPendingError) as pending:
            workflow.main()
        with VoscusOperatorClient(
            operator_key=OPERATOR_KEY, base_url=values["VOSCUS_API_URL"],
            default_project_id=values["VOSCUS_PROJECT_ID"], max_retries=0,
        ) as operator:
            operator.approvals.reject(
                pending.value.approval_id, reason="production rejection proof",
                idempotency_key="reject-shell",
            )
        monkeypatch.setenv("VOSCUS_SHELL_APPROVAL_ID", pending.value.approval_id)
        assert workflow.main() == 3
    finally:
        holder["server"].shutdown()
        thread.join(5)

    output = capsys.readouterr().out
    assert '"stage": "stopped"' in output
    assert '"outcome": "rejected"' in output
    assert remote_oid(bare, f"refs/heads/{workflow.DISPOSABLE_BRANCH}") is None
    assert not any(
        method == "POST" and url.endswith("/pulls")
        for method, url in holder["transport"].calls
    )

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    run = conn.execute(
        "SELECT run_id, session_id, status FROM runs WHERE objective LIKE 'edit,%'"
    ).fetchone()
    assert run is not None and run["status"] == "cancelled"
    assert conn.execute(
        "SELECT status FROM sessions WHERE session_id = ?", (run["session_id"],),
    ).fetchone()[0] == "completed"
    approval = conn.execute(
        "SELECT status, reviewer, identity_source FROM escalations "
        "WHERE escalation_id = ?", (pending.value.approval_id,),
    ).fetchone()
    assert tuple(approval) == ("rejected", "release-operator", "api_authenticated")
    assert conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE event_type IN "
        "('guarded_shell_executed', 'guarded_git_executed', "
        "'github_gateway_succeeded')"
    ).fetchone()[0] == 0
    conn.close()


def test_post_pr_reporting_crash_is_recovered_without_redispatch(
    tmp_path, monkeypatch, capsys,
):
    work, bare = make_repo(tmp_path)
    git(work, "checkout", "-q", "-b", workflow.DISPOSABLE_BRANCH)
    holder, thread, db_path = _start_server(
        tmp_path, work, bare, project_key="production-crash-project",
    )
    key_file = tmp_path / "agent-key"
    key_file.write_text(AGENT_KEY, encoding="utf-8")
    values = {
        "VOSCUS_API_URL": f"http://127.0.0.1:{holder['port']}",
        "VOSCUS_PROJECT_ID": "production-crash-project",
        "VOSCUS_AGENT_API_KEY_FILE": str(key_file),
        "VOSCUS_WORKFLOW_GITHUB_OWNER": "owner",
        "VOSCUS_WORKFLOW_GITHUB_REPOSITORY": workflow.DISPOSABLE_REPOSITORY,
        "VOSCUS_WORKFLOW_BRANCH": workflow.DISPOSABLE_BRANCH,
        "VOSCUS_WORKFLOW_DISPOSABLE_CONFIRMATION": workflow.DISPOSABLE_CONFIRMATION,
        "VOSCUS_WORKFLOW_PYTHON_EXECUTABLE": sys.executable,
        "VOSCUS_WORKFLOW_KEY_PREFIX": "live-production-crash",
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)

    original_update = github_idempotency.update
    injected = {"failed": False}

    def fail_first_success(connection, identity, *, expected_fencing_token, **fields):
        if fields.get("status") == "succeeded" and not injected["failed"]:
            injected["failed"] = True
            raise RuntimeError("injected post-provider terminal-report crash")
        return original_update(
            connection, identity,
            expected_fencing_token=expected_fencing_token, **fields,
        )

    try:
        with pytest.raises(VoscusApprovalPendingError) as shell_pending:
            workflow.main()
        with VoscusOperatorClient(
            operator_key=OPERATOR_KEY, base_url=values["VOSCUS_API_URL"],
            default_project_id=values["VOSCUS_PROJECT_ID"], max_retries=0,
        ) as operator:
            operator.approvals.approve(
                shell_pending.value.approval_id, reason="crash proof shell approval",
                idempotency_key="crash-approve-shell",
            )
        monkeypatch.setenv("VOSCUS_SHELL_APPROVAL_ID", shell_pending.value.approval_id)
        with pytest.raises(VoscusApprovalPendingError) as stage_pending:
            workflow.main()
        with VoscusOperatorClient(
            operator_key=OPERATOR_KEY, base_url=values["VOSCUS_API_URL"],
            default_project_id=values["VOSCUS_PROJECT_ID"], max_retries=0,
        ) as operator:
            operator.approvals.approve(
                stage_pending.value.approval_id, reason="crash proof stage approval",
                idempotency_key="crash-approve-stage",
            )
        monkeypatch.setenv("VOSCUS_STAGE_APPROVAL_ID", stage_pending.value.approval_id)
        monkeypatch.setattr(github_idempotency, "update", fail_first_success)
        with pytest.raises(VoscusServerError):
            workflow.main()

        assert sum(
            1 for method, url in holder["transport"].calls
            if method == "POST" and url.endswith("/pulls")
        ) == 1
        monkeypatch.setattr(github_idempotency, "update", original_update)
        with VoscusOperatorClient(
            operator_key=OPERATOR_KEY, agent_api_key=AGENT_KEY,
            base_url=values["VOSCUS_API_URL"],
            default_project_id=values["VOSCUS_PROJECT_ID"], max_retries=0,
        ) as operator:
            unknown = next(
                item for item in operator.recovery.list(status="unknown")
                if item.operation == "github.create_pull_request"
            )
            observation = operator.recovery.observe_evidence(unknown.operation_ref)
            resolved = operator.recovery.resolve(
                unknown.operation_ref, outcome=observation.outcome,
                reason="server-owned GitHub read verified the created PR",
                evidence=observation.evidence,
                idempotency_key="crash-resolve-pr",
            )
        assert resolved.status == "succeeded"
        assert workflow.main() == 0
    finally:
        monkeypatch.setattr(github_idempotency, "update", original_update)
        holder["server"].shutdown()
        thread.join(5)

    assert '"stage": "completed"' in capsys.readouterr().out
    assert sum(
        1 for method, url in holder["transport"].calls
        if method == "POST" and url.endswith("/pulls")
    ) == 1
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    run = conn.execute(
        "SELECT status FROM runs WHERE objective LIKE 'edit,%'"
    ).fetchone()
    assert run is not None and run["status"] == "succeeded"
    assert conn.execute(
        "SELECT COUNT(*) FROM executions WHERE status = 'unknown'"
    ).fetchone()[0] == 0
    assert conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE event_type = "
        "'execution_reconciliation_resolved'"
    ).fetchone()[0] == 1
    conn.close()


def test_github_preflight_outage_retries_without_provider_mutation(
    tmp_path, monkeypatch, capsys,
):
    work, bare = make_repo(tmp_path)
    git(work, "checkout", "-q", "-b", workflow.DISPOSABLE_BRANCH)
    holder, thread, db_path = _start_server(
        tmp_path, work, bare, project_key="production-outage-project",
    )
    key_file = tmp_path / "agent-key"
    key_file.write_text(AGENT_KEY, encoding="utf-8")
    values = {
        "VOSCUS_API_URL": f"http://127.0.0.1:{holder['port']}",
        "VOSCUS_PROJECT_ID": "production-outage-project",
        "VOSCUS_AGENT_API_KEY_FILE": str(key_file),
        "VOSCUS_WORKFLOW_GITHUB_OWNER": "owner",
        "VOSCUS_WORKFLOW_GITHUB_REPOSITORY": workflow.DISPOSABLE_REPOSITORY,
        "VOSCUS_WORKFLOW_BRANCH": workflow.DISPOSABLE_BRANCH,
        "VOSCUS_WORKFLOW_DISPOSABLE_CONFIRMATION": workflow.DISPOSABLE_CONFIRMATION,
        "VOSCUS_WORKFLOW_PYTHON_EXECUTABLE": sys.executable,
        "VOSCUS_WORKFLOW_KEY_PREFIX": "live-production-outage",
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)

    try:
        _approve_workflow_gates(values, monkeypatch, key_prefix="outage")
        holder["transport"].fail_next_branch_read = True
        assert workflow.main() == 0
        with ThreadPoolExecutor(max_workers=2) as pool:
            duplicates = list(pool.map(lambda _index: workflow.main(), range(2)))
        assert duplicates == [0, 0]
    finally:
        holder["server"].shutdown()
        thread.join(5)

    output = capsys.readouterr().out
    assert '"stage": "completed"' in output
    assert output.count('"stage": "completed_replay"') == 2
    assert sum(
        1 for method, url in holder["transport"].calls
        if method == "POST" and url.endswith("/pulls")
    ) == 1
    assert sum(
        1 for method, url in holder["transport"].calls
        if method == "GET" and "/branches/" in url
    ) == 3
    conn = sqlite3.connect(db_path)
    row = conn.execute(
        "SELECT status, fencing_token FROM github_gateway_requests "
        "WHERE project_id = 'production-outage-project'"
    ).fetchone()
    assert row == ("succeeded", 2)
    assert conn.execute(
        "SELECT status FROM runs WHERE objective LIKE 'edit,%'"
    ).fetchone()[0] == "succeeded"
    conn.close()


def test_database_outage_and_lost_api_response_replay_one_lifecycle(
    tmp_path, monkeypatch, capsys,
):
    work, bare = make_repo(tmp_path)
    git(work, "checkout", "-q", "-b", workflow.DISPOSABLE_BRANCH)
    holder, thread, db_path = _start_server(
        tmp_path, work, bare, project_key="production-database-outage-project",
    )
    key_file = tmp_path / "agent-key"
    key_file.write_text(AGENT_KEY, encoding="utf-8")
    values = {
        "VOSCUS_API_URL": f"http://127.0.0.1:{holder['port']}",
        "VOSCUS_PROJECT_ID": "production-database-outage-project",
        "VOSCUS_AGENT_API_KEY_FILE": str(key_file),
        "VOSCUS_WORKFLOW_GITHUB_OWNER": "owner",
        "VOSCUS_WORKFLOW_GITHUB_REPOSITORY": workflow.DISPOSABLE_REPOSITORY,
        "VOSCUS_WORKFLOW_BRANCH": workflow.DISPOSABLE_BRANCH,
        "VOSCUS_WORKFLOW_DISPOSABLE_CONFIRMATION": workflow.DISPOSABLE_CONFIRMATION,
        "VOSCUS_WORKFLOW_PYTHON_EXECUTABLE": sys.executable,
        "VOSCUS_WORKFLOW_KEY_PREFIX": "live-production-database-outage",
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    with holder["faults"]["lock"]:
        holder["faults"]["database_start_session"] = 1
        holder["faults"]["lose_run_create_response"] = 1

    try:
        _approve_workflow_gates(values, monkeypatch, key_prefix="database-outage")
        assert workflow.main() == 0
    finally:
        holder["server"].shutdown()
        thread.join(5)

    assert '"stage": "completed"' in capsys.readouterr().out
    assert sum(
        1 for method, url in holder["transport"].calls
        if method == "POST" and url.endswith("/pulls")
    ) == 1
    with holder["faults"]["lock"]:
        assert holder["faults"]["database_start_session"] == 0
        assert holder["faults"]["lose_run_create_response"] == 0
    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 1
    assert conn.execute("SELECT status FROM runs").fetchone()[0] == "succeeded"
    conn.close()


def test_two_inflight_workflows_share_one_mutation_pipeline(
    tmp_path, monkeypatch, capsys,
):
    work, bare = make_repo(tmp_path)
    git(work, "checkout", "-q", "-b", workflow.DISPOSABLE_BRANCH)
    holder, thread, db_path = _start_server(
        tmp_path, work, bare, project_key="production-inflight-project",
    )
    key_file = tmp_path / "agent-key"
    key_file.write_text(AGENT_KEY, encoding="utf-8")
    values = {
        "VOSCUS_API_URL": f"http://127.0.0.1:{holder['port']}",
        "VOSCUS_PROJECT_ID": "production-inflight-project",
        "VOSCUS_AGENT_API_KEY_FILE": str(key_file),
        "VOSCUS_WORKFLOW_GITHUB_OWNER": "owner",
        "VOSCUS_WORKFLOW_GITHUB_REPOSITORY": workflow.DISPOSABLE_REPOSITORY,
        "VOSCUS_WORKFLOW_BRANCH": workflow.DISPOSABLE_BRANCH,
        "VOSCUS_WORKFLOW_DISPOSABLE_CONFIRMATION": workflow.DISPOSABLE_CONFIRMATION,
        "VOSCUS_WORKFLOW_PYTHON_EXECUTABLE": sys.executable,
        "VOSCUS_WORKFLOW_KEY_PREFIX": "live-production-inflight",
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)

    try:
        _approve_workflow_gates(values, monkeypatch, key_prefix="inflight")
        real_client = workflow.VoscusClient
        both_running = threading.Barrier(2, timeout=30)

        class SynchronizedWorkflowClient(real_client):
            """Pause callers only after both observe the active run."""

            def start_run(self, *args, **kwargs):
                run = super().start_run(*args, **kwargs)
                both_running.wait()
                return run

        monkeypatch.setattr(workflow, "VoscusClient", SynchronizedWorkflowClient)
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _index: workflow.main(), range(2)))
        assert outcomes == [0, 0]
    finally:
        holder["server"].shutdown()
        thread.join(5)

    output = capsys.readouterr().out
    assert output.count('"stage": "completed"') == 2
    assert '"stage": "completed_replay"' not in output
    assert sum(
        1 for method, url in holder["transport"].calls
        if method == "POST" and url.endswith("/pulls")
    ) == 1
    assert git(
        work, "rev-list", "--count", f"main..{workflow.DISPOSABLE_BRANCH}",
    ).strip() == "1"
    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 1
    assert conn.execute(
        "SELECT COUNT(*) FROM executions WHERE status = 'unknown'"
    ).fetchone()[0] == 0
    conn.close()
