"""Production containment profile and negative authority regressions."""

from __future__ import annotations

import os
import hashlib
import shutil
import socket
import subprocess
from pathlib import Path
from uuid import uuid4

import pytest
import yaml

from scripts import containment_probe

_ROOT = Path(__file__).resolve().parent.parent
_OVERLAY = _ROOT / "docker-compose.containment.yml"
_AGENT_DOCKERFILE = _ROOT / "Dockerfile.agent"
_SERVER_DOCKERFILE = _ROOT / "Dockerfile"
_ROUTER_CONFIG = _ROOT / "containment" / "nginx.conf"
_CI_WORKFLOW = _ROOT / ".github" / "workflows" / "ci.yml"


class _ComposeLoader(yaml.SafeLoader):
    """Load Compose reset tags as their underlying YAML node values."""


def _construct_reset(loader, node):
    return loader.construct_sequence(node)


_ComposeLoader.add_constructor("!reset", _construct_reset)


def _overlay() -> dict:
    return yaml.load(_OVERLAY.read_text(encoding="utf-8"), Loader=_ComposeLoader)


def test_agent_has_only_control_plane_network_and_no_authority_mounts():
    agent = _overlay()["services"]["voscus-agent-sandbox"]
    assert agent["networks"] == ["agent_control"]
    assert "volumes" not in agent
    assert agent["read_only"] is True
    assert agent["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in agent["security_opt"]
    assert agent["pids_limit"] <= 64


def test_agent_receives_only_its_broker_credential():
    agent = _overlay()["services"]["voscus-agent-sandbox"]
    assert agent["secrets"] == ["agent_api_key"]
    assert set(agent["environment"]) == {
        "VOSCUS_API_URL",
        "VOSCUS_PROJECT_ID",
        "VOSCUS_AGENT_API_KEY_FILE",
    }
    assert all(
        name not in agent["environment"]
        for name in (
            "VOSCUS_AGENT_KEYS_FILE",
            "VOSCUS_OPERATOR_KEYS_FILE",
            "VOSCUS_GITHUB_TOKEN_FILE",
            "VOSCUS_SHELL_HMAC_KEY_FILE",
        )
    )


def test_production_agent_is_credential_blind_and_fixed_to_disposable_target():
    agent = _overlay()["services"]["voscus-production-agent"]
    assert agent["profiles"] == ["production-workflow"]
    assert agent["secrets"] == ["agent_api_key"]
    assert agent["networks"] == ["agent_control"]
    assert agent["command"] == [
        "python", "/opt/agent/production_agent_workflow.py",
    ]
    environment = agent["environment"]
    assert environment["VOSCUS_WORKFLOW_GITHUB_OWNER"] == "mghouse17"
    assert environment["VOSCUS_WORKFLOW_GITHUB_REPOSITORY"] == (
        "voscus-production-agent-workflow-demo"
    )
    assert environment["VOSCUS_WORKFLOW_BRANCH"] == (
        "codex/production-agent-workflow"
    )
    assert environment["VOSCUS_WORKFLOW_BASE_BRANCH"] == "main"
    assert all(
        forbidden not in environment
        for forbidden in (
            "VOSCUS_OPERATOR_KEYS_FILE", "VOSCUS_OPERATOR_API_KEY_FILE",
            "VOSCUS_GITHUB_TOKEN_FILE", "VOSCUS_GIT_HTTPS_TOKEN_FILE",
            "VOSCUS_WORKSPACE_ROOT",
        )
    )


def test_control_network_is_internal_and_provider_network_excludes_agent():
    overlay = _overlay()
    assert overlay["networks"]["agent_control"]["internal"] is True
    assert overlay["networks"]["broker_mesh"]["internal"] is True
    assert overlay["services"]["voscus"]["networks"] == ["broker_mesh"]
    assert "provider_egress" in overlay["services"]["voscus-provider-gateway"]["networks"]
    assert "provider_egress" in overlay["services"]["voscus-git-transport"]["networks"]
    assert "provider_egress" not in overlay["services"]["voscus-agent-sandbox"]["networks"]
    assert "provider_egress" not in overlay["services"]["voscus-production-agent"]["networks"]
    reconciler = overlay["services"]["voscus-reconciler"]
    assert reconciler["networks"] == ["provider_egress"]
    assert "broker_mesh" not in reconciler["networks"]


def test_only_broker_gets_workspace_and_provider_credentials():
    overlay = _overlay()
    workspace = overlay["services"]["voscus"]
    gateway = overlay["services"]["voscus-provider-gateway"]
    git_transport = overlay["services"]["voscus-git-transport"]
    agent = overlay["services"]["voscus-agent-sandbox"]
    assert "voscus_workspace:/workspace" in workspace["volumes"]
    assert "voscus_git_metadata:/workspace/.git:ro" in workspace["volumes"]
    assert "github_token" not in workspace["secrets"]
    assert "VOSCUS_GITHUB_TOKEN_FILE" not in workspace["environment"]
    assert workspace["environment"]["VOSCUS_OPERATOR_KEYS_FILE"] == (
        "/run/secrets/operator_keys"
    )
    assert "shell_hmac_key" not in gateway["secrets"]
    assert "github_token" in gateway["secrets"]
    assert "operator_keys" in gateway["secrets"]
    assert "VOSCUS_WORKSPACE_ROOT" not in gateway["environment"]
    assert all("/workspace" not in str(mount) for mount in gateway["volumes"])
    reconciler = overlay["services"]["voscus-reconciler"]
    assert "github_token" in reconciler["secrets"]
    assert reconciler["environment"]["VOSCUS_GITHUB_TOKEN_FILE"] == (
        "/run/secrets/github_token"
    )
    assert all("/workspace" not in str(mount) for mount in reconciler.get("volumes", []))
    assert "voscus_workspace:/workspace" in git_transport["volumes"]
    assert "voscus_git_metadata:/workspace/.git" in git_transport["volumes"]
    assert "voscus_git_metadata:/workspace/.git:ro" not in git_transport["volumes"]
    assert git_transport["secrets"] == ["agent_keys", "git_https_token"]
    assert "shell_hmac_key" not in git_transport["secrets"]
    assert "github_token" not in git_transport["secrets"]
    assert "operator_keys" not in git_transport["secrets"]
    assert not set(workspace["secrets"]).intersection(agent["secrets"])
    assert not set(gateway["secrets"]).intersection(agent["secrets"])
    assert workspace["environment"]["VOSCUS_WORKSPACE_ROOT"] == "/workspace"
    assert workspace["environment"]["VOSCUS_SERVICE_ROLE"] == "workspace_executor"
    assert gateway["environment"]["VOSCUS_SERVICE_ROLE"] == "provider_gateway"
    assert git_transport["environment"]["VOSCUS_SERVICE_ROLE"] == (
        "git_transport_executor"
    )


def test_reusable_operator_key_is_never_mounted_into_a_service():
    overlay = _OVERLAY.read_text(encoding="utf-8")
    assert "operator_id=sha256 verifier file" in overlay
    assert "operator_id=credential secret file" not in overlay


def test_git_metadata_is_writable_only_in_typed_git_transport():
    overlay = _overlay()
    services = overlay["services"]
    assert "voscus_git_metadata" in overlay["volumes"]
    assert services["voscus"]["volumes"].count(
        "voscus_git_metadata:/workspace/.git:ro"
    ) == 1
    assert services["voscus-git-transport"]["volumes"].count(
        "voscus_git_metadata:/workspace/.git"
    ) == 1
    for name, service in services.items():
        if name not in {"voscus", "voscus-git-transport"}:
            assert all("voscus_git_metadata" not in str(item)
                       for item in service.get("volumes", [])), name


def test_router_is_only_agent_path_and_has_no_authority():
    overlay = _overlay()
    router = overlay["services"]["voscus-router"]
    agent = overlay["services"]["voscus-agent-sandbox"]
    assert set(router["networks"]) == {"agent_control", "broker_mesh"}
    assert "secrets" not in router
    assert router["ports"] == ["127.0.0.1:${VOSCUS_HTTP_PORT:-5000}:8080"]
    assert overlay["services"]["voscus"]["ports"] == []
    assert agent["environment"]["VOSCUS_API_URL"] == "http://voscus-router:8080"
    assert agent["depends_on"] == {"voscus-router": {"condition": "service_healthy"}}


def test_router_sends_only_provider_paths_to_credentialed_service():
    config = _ROUTER_CONFIG.read_text(encoding="utf-8")
    assert "location = /github/operations" in config
    assert "location ^~ /recovery/" in config
    assert "location = /approvals" in config
    assert "location ^~ /approvals/" in config
    assert config.count("proxy_pass http://voscus-provider-gateway:5000") == 4
    assert "location = /git/operations" in config
    assert config.count("proxy_pass http://voscus-git-transport:5000") == 1
    assert "location /" in config
    assert "proxy_pass http://voscus:5000" in config


def test_all_runtime_services_drop_privilege_and_use_read_only_roots():
    for name, service in _overlay()["services"].items():
        assert service["read_only"] is True, name
        assert service["cap_drop"] == ["ALL"], name
        assert "no-new-privileges:true" in service["security_opt"], name


def test_split_roles_share_one_database_without_replication_or_migration_race():
    services = _overlay()["services"]
    gateway = services["voscus-provider-gateway"]
    git_transport = services["voscus-git-transport"]
    assert "voscus_data:/app/data" in gateway["volumes"]
    assert gateway["depends_on"] == {"voscus": {"condition": "service_healthy"}}
    assert git_transport["depends_on"] == {
        "voscus": {"condition": "service_healthy"}
    }
    for name in (
        "voscus", "voscus-provider-gateway", "voscus-git-transport",
        "voscus-reconciler",
    ):
        assert services[name].get("deploy", {}).get("replicas", 1) == 1
    assert "ports" not in gateway


def test_agent_image_contains_sdk_but_not_server_or_git_install():
    text = _AGENT_DOCKERFILE.read_text(encoding="utf-8")
    assert "COPY src/voscus_sdk " in text
    assert "COPY src/voscus " not in text
    assert "COPY policies " not in text
    assert "apt-get" not in text
    assert "USER agent" in text


def test_server_image_prepares_nonroot_git_metadata_mountpoint_and_helper():
    text = _SERVER_DOCKERFILE.read_text(encoding="utf-8")
    assert "mkdir -p /app/data /workspace/.git" in text
    assert "chown -R app:app /app/data /workspace" in text
    assert "chmod 0555 /app/scripts/git_askpass.py" in text


def test_secret_mounts_require_operator_supplied_files():
    for definition in _overlay()["secrets"].values():
        assert ":?" in definition["file"]


def test_ci_requires_a_separate_non_skippable_docker_boundary_job():
    workflow = yaml.safe_load(_CI_WORKFLOW.read_text(encoding="utf-8"))
    ordinary_steps = workflow["jobs"]["lint-test-build"]["steps"]
    ordinary_test = next(step for step in ordinary_steps if step["name"] == "Test")
    assert "not docker" in ordinary_test["run"]

    containment = workflow["jobs"]["docker-containment"]
    steps = containment["steps"]
    daemon_gate = next(
        step for step in steps if step["name"] == "Require Docker and Compose"
    )
    proof = next(
        step for step in steps if step["name"] == "Execute containment boundary proof"
    )
    assert "docker info" in daemon_gate["run"]
    assert "docker compose version" in daemon_gate["run"]
    assert "-m docker" in proof["run"]


def test_probe_rejects_successful_provider_connection(monkeypatch):
    class _Connection:
        def close(self):
            return None

    monkeypatch.setattr(socket, "create_connection", lambda *_args, **_kwargs: _Connection())
    with pytest.raises(RuntimeError, match="direct provider egress"):
        containment_probe._assert_no_provider_egress()  # pylint: disable=protected-access


def test_probe_accepts_network_level_provider_denial(monkeypatch):
    def denied(*_args, **_kwargs):
        raise OSError("network unreachable")

    monkeypatch.setattr(socket, "create_connection", denied)
    containment_probe._assert_no_provider_egress()  # pylint: disable=protected-access


def test_probe_rejects_direct_backend_reachability(monkeypatch):
    class _Connection:
        def close(self):
            return None

    monkeypatch.setattr(socket, "create_connection", lambda *_args, **_kwargs: _Connection())
    with pytest.raises(RuntimeError, match="bypass the control-plane router"):
        containment_probe._assert_no_backend_bypass()  # pylint: disable=protected-access


def _docker_ready() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        result = subprocess.run(
            ["docker", "info"], capture_output=True, timeout=30, check=False,
            stdin=subprocess.DEVNULL,
        )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@pytest.mark.docker
@pytest.mark.skipif(not _docker_ready(), reason="Docker daemon not reachable")
def test_containment_compose_is_accepted_by_docker(tmp_path):
    secrets = {
        "VOSCUS_AGENT_KEYS_SECRET_FILE": (
            "contained-agent=sha256:"
            + hashlib.sha256(b"agent-test-key").hexdigest()
        ),
        "VOSCUS_AGENT_API_KEY_SECRET_FILE": "agent-test-key",
        "VOSCUS_OPERATOR_KEYS_SECRET_FILE": (
            "operator=sha256:"
            + hashlib.sha256(b"operator-test-key").hexdigest()
        ),
        "VOSCUS_GITHUB_TOKEN_SECRET_FILE": "github-test-token",
        "VOSCUS_GIT_HTTPS_TOKEN_SECRET_FILE": "git-https-test-token",
        "VOSCUS_SHELL_HMAC_KEY_SECRET_FILE": "x" * 32,
    }
    env = dict(os.environ)
    for name, value in secrets.items():
        path = tmp_path / name.lower()
        path.write_text(value, encoding="utf-8")
        env[name] = str(path.resolve())
    env["VOSCUS_GITHUB_ALLOWED_REPOSITORIES"] = "owner/repository"
    result = subprocess.run(
        [
            "docker", "compose", "-f", "docker-compose.yml", "-f",
            "docker-compose.containment.yml", "--profile", "containment", "config", "-q",
        ],
        cwd=_ROOT, env=env, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=60,
        check=False, stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.docker
@pytest.mark.skipif(not _docker_ready(), reason="Docker daemon not reachable")
def test_contained_agent_runtime_proves_negative_authority(tmp_path):
    secrets = {
        "VOSCUS_AGENT_KEYS_SECRET_FILE": (
            "contained-agent=sha256:"
            + hashlib.sha256(b"agent-test-key").hexdigest()
        ),
        "VOSCUS_AGENT_API_KEY_SECRET_FILE": "agent-test-key",
        "VOSCUS_OPERATOR_KEYS_SECRET_FILE": (
            "operator=sha256:"
            + hashlib.sha256(b"operator-test-key").hexdigest()
        ),
        "VOSCUS_GITHUB_TOKEN_SECRET_FILE": "github-test-token",
        "VOSCUS_GIT_HTTPS_TOKEN_SECRET_FILE": "git-https-test-token",
        "VOSCUS_SHELL_HMAC_KEY_SECRET_FILE": "x" * 32,
    }
    env = dict(os.environ)
    for name, value in secrets.items():
        path = tmp_path / name.lower()
        path.write_text(value, encoding="utf-8")
        env[name] = str(path.resolve())
    env["VOSCUS_GITHUB_ALLOWED_REPOSITORIES"] = "owner/repository"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as port_socket:
        port_socket.bind(("127.0.0.1", 0))
        env["VOSCUS_HTTP_PORT"] = str(port_socket.getsockname()[1])
    project = f"voscus-containment-{uuid4().hex[:8]}"
    base = [
        "docker", "compose", "-f", "docker-compose.yml", "-f",
        "docker-compose.containment.yml", "--profile", "containment", "-p", project,
    ]

    def run(arguments: list[str], timeout: int = 900):
        return subprocess.run(
            [*base, *arguments], cwd=_ROOT, env=env, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout,
            check=False, stdin=subprocess.DEVNULL,
        )

    def exec_python(service: str, code: str, *arguments: str):
        result = run(
            ["exec", "-T", service, "python", "-c", code, *arguments], timeout=60,
        )
        assert result.returncode == 0, (
            f"{service} runtime boundary check failed\n"
            f"stdout:\n{result.stdout[-2000:]}\nstderr:\n{result.stderr[-2000:]}"
        )
        return result

    try:
        build = run(
            [
                "build", "voscus", "voscus-provider-gateway",
                "voscus-git-transport", "voscus-agent-sandbox",
            ]
        )
        assert build.returncode == 0, build.stderr[-3000:]
        up = run(["up", "-d", "--wait", "voscus-router"], timeout=240)
        assert up.returncode == 0, up.stderr[-3000:]

        # Prove role separation in the running images, not only in parsed YAML.
        missing_route = (
            "import sys, urllib.error, urllib.request; "
            "request=urllib.request.Request('http://127.0.0.1:5000'+sys.argv[1], "
            "data=b'{}', headers={'Content-Type':'application/json'}, method='POST'); "
            "status=0; "
            "\ntry:\n urllib.request.urlopen(request, timeout=3)"
            "\nexcept urllib.error.HTTPError as exc:\n status=exc.code"
            "\nraise SystemExit(0 if status == 404 else 1)"
        )
        for service, forbidden_route in (
            ("voscus", "/github/operations"),
            ("voscus", "/git/operations"),
            ("voscus-provider-gateway", "/filesystem/operations"),
            ("voscus-provider-gateway", "/shell/operations"),
            ("voscus-provider-gateway", "/git/operations"),
            ("voscus-git-transport", "/filesystem/operations"),
            ("voscus-git-transport", "/shell/operations"),
            ("voscus-git-transport", "/github/operations"),
            ("voscus-git-transport", "/approvals"),
        ):
            exec_python(service, missing_route, forbidden_route)

        # The generic workspace role can mutate the working tree but not Git
        # metadata; only the typed Git role can write the separate .git volume.
        exec_python(
            "voscus",
            "from pathlib import Path; p=Path('/workspace/runtime-write-proof'); "
            "p.write_text('ok', encoding='utf-8'); p.unlink()",
        )
        exec_python(
            "voscus",
            "from pathlib import Path; p=Path('/workspace/.git/must-fail'); ok=False; "
            "\ntry:\n p.write_text('denied', encoding='utf-8')"
            "\nexcept OSError:\n ok=True"
            "\nraise SystemExit(0 if ok else 1)",
        )
        exec_python(
            "voscus-git-transport",
            "from pathlib import Path; p=Path('/workspace/.git/git-role-proof'); "
            "p.write_text('ok', encoding='utf-8'); p.unlink()",
        )

        secret_check = (
            "import sys; from pathlib import Path; "
            "required=sys.argv[1].split(',') if sys.argv[1] else []; "
            "forbidden=sys.argv[2].split(',') if sys.argv[2] else []; "
            "raise SystemExit(0 if all(Path(p).is_file() for p in required) "
            "and all(not Path(p).exists() for p in forbidden) else 1)"
        )
        agent_keys = "/run/secrets/agent_keys"
        operator_keys = "/run/secrets/operator_keys"
        github_token = "/run/secrets/github_token"
        git_token = "/run/secrets/git_https_token"
        shell_key = "/run/secrets/shell_hmac_key"
        exec_python(
            "voscus", secret_check,
            ",".join((agent_keys, operator_keys, shell_key)),
            ",".join((github_token, git_token)),
        )
        exec_python(
            "voscus-provider-gateway", secret_check,
            ",".join((agent_keys, operator_keys, github_token)),
            ",".join((git_token, shell_key)),
        )
        exec_python(
            "voscus-git-transport", secret_check,
            ",".join((agent_keys, git_token)),
            ",".join((operator_keys, github_token, shell_key)),
        )

        probe = run(["run", "--rm", "--no-deps", "voscus-agent-sandbox"], timeout=120)
        assert probe.returncode == 0, probe.stderr[-3000:]
        assert '"containment": "verified"' in probe.stdout
        assert '"broker": "reachable"' in probe.stdout
        assert '"authenticated_sdk_workload": "verified"' in probe.stdout
    finally:
        run(["down", "-v", "--remove-orphans", "--rmi", "local"], timeout=180)
