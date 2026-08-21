"""Authenticated remote guarded executor route regressions."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from tests.project_provisioning import provision_for_app
from voscus.app import create_app
from voscus.config import Config
from voscus.guarded_files.service import GuardedFilesystem
from voscus.guarded_files.errors import AuthorizationRequiredError
from voscus.guarded_git.service import GuardedGit
from voscus.guarded_shell.service import GuardedShell


class ExecutorConfig(Config):
    TESTING = True
    VOSCUS_AGENT_KEYS = {"agent-key": "agent-1"}
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_WORKSPACE_ROOT = None


class FakeFacade:
    """Record facade calls and return public connector-shaped results."""

    def __init__(self):
        self.calls = []

    def _result(self, operation, **extra):
        body = {"operation": operation, "operation_id": "op-1", "decision": "ALLOW",
                "warnings": [], "source": "file.txt", "destination": None}
        body.update({key: value for key, value in extra.items()
                     if key not in {"content", "encoding"}})
        return SimpleNamespace(to_dict=lambda: body, **extra)

    def read(self, path, **kwargs):
        self.calls.append(("read", path, kwargs))
        return self._result("read", content=b"hello", encoding=None)

    def run(self, executable, arguments, **kwargs):
        self.calls.append(("run", executable, arguments, kwargs))
        return self._result("run", public_outcome="succeeded", exit_code=0,
                            timed_out=False)

    def commit(self, message, **kwargs):
        self.calls.append(("commit", message, kwargs))
        return self._result("commit", public_outcome="succeeded",
                            head_before="a", head_after="b")

    def stage(self, paths, **kwargs):
        self.calls.append(("stage", paths, kwargs))
        return self._result("stage", public_outcome="succeeded",
                            head_before="a", head_after="a")


def _app_and_facades():
    app = create_app(ExecutorConfig)
    provision_for_app(app, project_key="project-1", agent_ids=("agent-1",))
    files, shell, git = FakeFacade(), FakeFacade(), FakeFacade()
    app.config.update(VOSCUS_GUARDED_FILESYSTEM=files, VOSCUS_GUARDED_SHELL=shell,
                      VOSCUS_GUARDED_GIT=git)
    return app, files, shell, git


def _headers(project="project-1"):
    return {"Authorization": "Bearer agent-key", "Idempotency-Key": "same-key",
            "X-Voscus-Project-ID": project}


def test_filesystem_read_authenticates_and_returns_base64_content():
    app, files, _shell, _git = _app_and_facades()
    response = app.test_client().post(
        "/filesystem/operations", json={"operation": "read", "path": "file.txt"},
        headers=_headers(),
    )
    assert response.status_code == 200
    assert response.get_json()["content_base64"] == "aGVsbG8="
    assert files.calls[0][2]["actor"].actor_id == "agent-1"
    assert files.calls[0][2]["operation_key"].startswith("remote:")
    assert "same-key" not in files.calls[0][2]["operation_key"]


def test_project_scope_is_bound_into_outer_operation_key():
    app, files, _shell, _git = _app_and_facades()
    client = app.test_client()
    for project in ("project-1", "project-2"):
        assert client.post("/filesystem/operations",
                           json={"operation": "read", "path": "file.txt"},
                           headers=_headers(project)).status_code == 200
    assert files.calls[0][2]["operation_key"] != files.calls[1][2]["operation_key"]


def test_shell_and_git_are_structured_and_server_disclose_no_configuration():
    app, _files, shell, git = _app_and_facades()
    client = app.test_client()
    shell_response = client.post(
        "/shell/operations",
        json={"operation": "run", "executable": "tool", "arguments": ["--version"],
              "declared_network": {"required": False, "hosts": [], "ports": [],
                                   "protocols": []}}, headers=_headers(),
    )
    git_response = client.post(
        "/git/operations", json={"operation": "commit", "message": "safe"},
        headers=_headers(),
    )
    assert shell_response.status_code == 200 and git_response.status_code == 200
    assert shell.calls[0][2] == ("--version",)
    assert git.calls[0][1] == "safe"
    assert "workspace_root" not in shell_response.get_json()
    assert "git_executable" not in git_response.get_json()


def test_git_stage_is_typed_and_path_bounded():
    app, _files, _shell, git = _app_and_facades()
    response = app.test_client().post(
        "/git/operations", json={"operation": "stage", "paths": ["src/app.py"]},
        headers=_headers(),
    )
    assert response.status_code == 200
    assert git.calls[0][0:2] == ("stage", ("src/app.py",))


def test_executor_routes_fail_closed_on_auth_key_and_unknown_fields():
    app, _files, _shell, _git = _app_and_facades()
    client = app.test_client()
    assert client.post("/git/operations", json={"operation": "commit", "message": "m"},
                       headers={"Idempotency-Key": "k"}).status_code == 401
    assert client.post("/git/operations", json={"operation": "commit", "message": "m"},
                       headers={"Authorization": "Bearer agent-key"}).status_code == 400
    rejected = client.post(
        "/git/operations", json={"operation": "commit", "message": "m",
                                 "git_executable": "evil"}, headers=_headers(),
    )
    assert rejected.status_code == 400
    assert rejected.get_json()["error"]["code"] == "invalid_request"


@pytest.mark.parametrize(
    "operation",
    ["branch", "checkout", "reset", "rebase", "merge", "tag", "add", "restore"],
)
def test_remote_git_contract_rejects_unsupported_mutations(operation: str):
    app, _files, _shell, git = _app_and_facades()
    response = app.test_client().post(
        "/git/operations", json={"operation": operation}, headers=_headers()
    )
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request"
    assert git.calls == []


def test_app_composes_concrete_server_owned_executors(tmp_path):
    (tmp_path / "hello.txt").write_text("hello", encoding="utf-8")
    config = type("ConcreteExecutorConfig", (ExecutorConfig,), {
        "VOSCUS_WORKSPACE_ROOT": str(tmp_path.resolve()),
        "VOSCUS_SHELL_HMAC_KEY": "x" * 32,
    })
    app = create_app(config)
    assert isinstance(app.config["VOSCUS_GUARDED_FILESYSTEM"], GuardedFilesystem)
    assert isinstance(app.config["VOSCUS_GUARDED_SHELL"], GuardedShell)
    assert isinstance(app.config["VOSCUS_GUARDED_GIT"], GuardedGit)
    response = app.test_client().post(
        "/filesystem/operations", json={"operation": "read", "path": "hello.txt"},
        headers=_headers(),
    )
    assert response.status_code == 200
    assert response.get_json()["content_base64"] == "aGVsbG8="


def test_guarded_operation_is_linked_to_authenticated_session_and_run(tmp_path):
    (tmp_path / "hello.txt").write_text("hello", encoding="utf-8")
    config = type("LinkedExecutorConfig", (ExecutorConfig,), {
        "VOSCUS_WORKSPACE_ROOT": str(tmp_path.resolve()),
        "VOSCUS_SHELL_HMAC_KEY": "x" * 32,
    })
    app = create_app(config)
    provision_for_app(app, project_key="project-1", agent_ids=("agent-1",))
    client = app.test_client()
    session = client.post(
        "/sessions", json={"agent_name": "production-agent"},
        headers=_headers() | {"Idempotency-Key": "linked-session"},
    ).get_json()
    run = client.post(
        f"/sessions/{session['session_id']}/runs",
        json={"objective": "full production workflow"},
        headers=_headers() | {"Idempotency-Key": "linked-run"},
    ).get_json()
    response = client.post(
        "/filesystem/operations",
        json={
            "operation": "read", "path": "hello.txt",
            "session_id": session["session_id"], "run_id": run["run_id"],
        },
        headers=_headers() | {"Idempotency-Key": "linked-read"},
    )
    assert response.status_code == 200

    conn = app.config["VOSCUS_DB_SERVICE"].connection
    execution = conn.execute(
        "SELECT action_id, decision_id, project_id, session_id, run_id "
        "FROM executions ORDER BY created_at DESC LIMIT 1"
    ).fetchone()
    assert execution is not None
    assert execution["session_id"] == session["session_id"]
    assert execution["run_id"] == run["run_id"]
    for table, identifier in (
        ("actions", execution["action_id"]),
        ("decisions", execution["decision_id"]),
    ):
        row = conn.execute(
            f"SELECT project_id, session_id, run_id FROM {table} "  # nosec B608
            f"WHERE {table[:-1]}_id = ?", (identifier,),
        ).fetchone()
        assert tuple(row) == (
            execution["project_id"], session["session_id"], run["run_id"],
        )


def test_escalation_is_nonblocking_and_returns_resumable_approval():
    app, files, _shell, _git = _app_and_facades()

    def pending(*_args, **_kwargs):
        raise AuthorizationRequiredError(approval_id="approval-1")

    files.read = pending
    response = app.test_client().post(
        "/filesystem/operations", json={"operation": "read", "path": "file.txt"},
        headers=_headers(),
    )
    assert response.status_code == 409
    assert response.get_json()["error"]["code"] == "approval_pending"
    assert response.get_json()["approval_id"] == "approval-1"
