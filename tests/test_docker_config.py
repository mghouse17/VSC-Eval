"""Deployment configuration tests: Dockerfile, docker-compose.yml,
.dockerignore, examples/action.json, and docs/deployment.md.

Two tiers:
- Static tests always run and need no Docker daemon.
- Integration tests are marked ``docker`` and skip cleanly when a Docker
  daemon (and the compose plugin) is not reachable.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import time
import urllib.request
from pathlib import Path
from types import ModuleType, SimpleNamespace
from uuid import uuid4

import pytest
import yaml

from voscus.engine.action_schema import Action

_REPO_ROOT = Path(__file__).resolve().parent.parent
_DOCKERFILE = _REPO_ROOT / "Dockerfile"
_COMPOSE_FILE = _REPO_ROOT / "docker-compose.yml"
_DOCKERIGNORE = _REPO_ROOT / ".dockerignore"
_DEPLOYMENT_DOC = _REPO_ROOT / "docs" / "deployment.md"
_README = _REPO_ROOT / "README.md"
_EXAMPLE_ACTION = _REPO_ROOT / "examples" / "action.json"
_GUNICORN_CONF = _REPO_ROOT / "gunicorn.conf.py"
_CONTAINER_SMOKE = _REPO_ROOT / "scripts" / "container_smoke.py"

# Compose-control variables that could redirect test invocations to a
# different project or file entirely — always scrubbed from the subprocess
# environment alongside every inherited VOSCUS_* value.
_COMPOSE_CONTROL_VARS = frozenset(
    {"COMPOSE_FILE", "COMPOSE_PROFILES", "COMPOSE_ENV_FILES", "COMPOSE_PROJECT_NAME"}
)


# ---------------------------------------------------------------------------
# Conservative Dockerfile parsing (structure, not substring matching)
# ---------------------------------------------------------------------------


def _dockerfile_instructions() -> list[tuple[str, str]]:
    """Parse the Dockerfile into (INSTRUCTION, args) pairs.

    Strips comments and blank lines and folds backslash line
    continuations, so tests assert on structure rather than raw text.
    """
    lines: list[str] = []
    for raw in _DOCKERFILE.read_text(encoding="utf-8").splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lines.append(stripped)

    folded: list[str] = []
    buffer = ""
    for line in lines:
        if line.endswith("\\"):
            buffer += line[:-1] + " "
        else:
            buffer += line
            folded.append(buffer)
            buffer = ""
    if buffer:
        folded.append(buffer)

    instructions: list[tuple[str, str]] = []
    for line in folded:
        parts = line.split(None, 1)
        instructions.append((parts[0].upper(), parts[1].strip() if len(parts) > 1 else ""))
    return instructions


def _dockerfile_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for instruction, args in _dockerfile_instructions():
        if instruction != "ENV":
            continue
        for token in args.split():
            if "=" in token:
                key, _, value = token.partition("=")
                env[key] = value
    return env


def _dockerfile_cmd_tokens() -> list[str]:
    cmds = [args for instruction, args in _dockerfile_instructions() if instruction == "CMD"]
    assert len(cmds) == 1, f"expected exactly one CMD, found {len(cmds)}"
    tokens = json.loads(cmds[0])
    assert isinstance(tokens, list)
    return tokens


def _compose() -> dict:
    return yaml.safe_load(_COMPOSE_FILE.read_text(encoding="utf-8"))


def _dockerignore_lines() -> list[str]:
    lines = []
    for raw in _DOCKERIGNORE.read_text(encoding="utf-8").splitlines():
        stripped = raw.strip()
        if stripped and not stripped.startswith("#"):
            lines.append(stripped)
    return lines


def _extract_section(text: str, heading_prefix: str) -> str:
    """Return the markdown section whose ## heading starts with the prefix,
    up to (excluding) the next ## heading."""
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if line.startswith(heading_prefix):
            start = i
            break
    assert start is not None, f"section {heading_prefix!r} not found"
    end = len(lines)
    for i in range(start + 1, len(lines)):
        if lines[i].startswith("## "):
            end = i
            break
    return "\n".join(lines[start:end])


def test_container_smoke_defers_voscus_imports_until_after_environment_setup():
    """Loading the smoke module must not freeze deployment config too early."""
    tree = ast.parse(_CONTAINER_SMOKE.read_text(encoding="utf-8"))
    imports: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module is not None:
            imports.append(node.module)
        elif isinstance(node, ast.Import):
            imports.extend(alias.name for alias in node.names)
    assert not any(module == "voscus" or module.startswith("voscus.") for module in imports)


def test_container_smoke_posts_are_idempotency_keyed():
    """Both mutating smoke requests must exercise the production API contract."""
    source = _CONTAINER_SMOKE.read_text(encoding="utf-8")
    assert source.count('"Idempotency-Key": "container-smoke-') == 2


# ---------------------------------------------------------------------------
# Dockerfile (static)
# ---------------------------------------------------------------------------


def test_dockerfile_uses_slim_python_base():
    froms = [args for inst, args in _dockerfile_instructions() if inst == "FROM"]
    assert froms == ["python:3.12-slim"]


def test_dockerfile_runs_as_non_root_user():
    instructions = _dockerfile_instructions()
    user_indices = [i for i, (inst, _) in enumerate(instructions) if inst == "USER"]
    assert len(user_indices) == 1
    user_index = user_indices[0]
    assert instructions[user_index][1] == "app"

    chown_indices = [
        i for i, (inst, args) in enumerate(instructions)
        if inst == "RUN" and "chown" in args and "/app/data" in args
    ]
    assert chown_indices, "expected a RUN that chowns /app/data before USER"
    assert max(chown_indices) < user_index


def test_dockerfile_uses_exec_form_command():
    tokens = _dockerfile_cmd_tokens()  # json.loads inside asserts exec form
    assert all(isinstance(t, str) for t in tokens)


def test_dockerfile_uses_single_gunicorn_worker():
    tokens = _dockerfile_cmd_tokens()
    assert tokens[0] == "gunicorn"
    workers_index = tokens.index("--workers")
    assert tokens[workers_index + 1] == "1"


def _load_gunicorn_conf() -> ModuleType:
    """Load gunicorn.conf.py by path (its filename is not a valid module name)."""
    spec = importlib.util.spec_from_file_location("voscus_gunicorn_conf", _GUNICORN_CONF)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_gunicorn_conf_pins_single_worker():
    assert _load_gunicorn_conf().workers == 1


def test_gunicorn_conf_on_starting_rejects_multiple_workers():
    """The authoritative enforcement: gunicorn refuses to boot with != 1 worker."""
    on_starting = _load_gunicorn_conf().on_starting
    for bad in (0, 2, 4):
        server = SimpleNamespace(cfg=SimpleNamespace(workers=bad))
        with pytest.raises(RuntimeError, match="requires exactly 1 gunicorn worker"):
            on_starting(server)


def test_gunicorn_conf_on_starting_allows_single_worker():
    on_starting = _load_gunicorn_conf().on_starting
    on_starting(SimpleNamespace(cfg=SimpleNamespace(workers=1)))  # must not raise


def test_dockerfile_copies_gunicorn_conf():
    copies = [args.split() for inst, args in _dockerfile_instructions() if inst == "COPY"]
    assert ["gunicorn.conf.py", "."] in copies


def test_dockerfile_cmd_loads_gunicorn_conf():
    """The CMD must load the config file so on_starting runs at gunicorn startup."""
    tokens = _dockerfile_cmd_tokens()
    assert "-c" in tokens or "--config" in tokens
    flag = "-c" if "-c" in tokens else "--config"
    assert tokens[tokens.index(flag) + 1] == "gunicorn.conf.py"


def test_dockerfile_does_not_use_flask_development_server():
    tokens = _dockerfile_cmd_tokens()
    assert "flask" not in tokens
    assert not ("run" in tokens and "flask" in " ".join(tokens))


def test_dockerfile_sets_single_worker_env():
    assert _dockerfile_env().get("VOSCUS_WORKERS") == "1"


def test_dockerfile_pythonpath_matches_copied_src_layout():
    """Regression pin for the original boot-blocking bug: PYTHONPATH=/app
    with the package copied to /app/src/voscus made `import voscus` fail."""
    assert _dockerfile_env().get("PYTHONPATH") == "/app/src"
    copies = [args.split() for inst, args in _dockerfile_instructions() if inst == "COPY"]
    assert ["src", "./src"] in copies


def test_dockerfile_logs_to_stdout():
    tokens = _dockerfile_cmd_tokens()
    assert tokens[tokens.index("--access-logfile") + 1] == "-"
    assert tokens[tokens.index("--error-logfile") + 1] == "-"


def test_dockerfile_copies_examples_directory():
    copies = [args.split() for inst, args in _dockerfile_instructions() if inst == "COPY"]
    assert ["examples", "./examples"] in copies


# ---------------------------------------------------------------------------
# docker-compose.yml (static)
# ---------------------------------------------------------------------------


def test_compose_exposes_port_5000():
    service = _compose()["services"]["voscus"]
    ports = service["ports"]
    assert len(ports) == 1
    binding = ports[0]
    assert binding.startswith("127.0.0.1:"), "host binding must be loopback-only"
    assert binding.endswith(":5000"), "container port must be 5000"
    assert "5000" in binding.split(":", 1)[1]  # default host port is 5000


def test_compose_sets_database_path():
    env = _compose()["services"]["voscus"]["environment"]
    assert env["VOSCUS_DB_PATH"] == "/app/data/voscus.db"


def test_compose_sets_single_worker():
    env = _compose()["services"]["voscus"]["environment"]
    assert env["VOSCUS_WORKERS"] == "1"


def test_compose_mounts_data_volume():
    compose = _compose()
    volumes = compose["services"]["voscus"]["volumes"]
    short_mounts = [v for v in volumes if isinstance(v, str)]
    assert "voscus_data:/app/data" in short_mounts
    assert "voscus_data" in compose["volumes"]


def test_compose_mounts_policy_read_only():
    compose = _compose()
    volumes = compose["services"]["voscus"]["volumes"]
    policy_mounts = [
        v for v in volumes
        if isinstance(v, dict) and v.get("target") == "/app/policies"
    ]
    assert len(policy_mounts) == 1
    mount = policy_mounts[0]
    assert mount["type"] == "bind"
    assert mount["source"] == "./policies"
    assert mount["read_only"] is True
    # Fail closed on a missing host path instead of silently creating an
    # empty directory that masks the image's baked-in policies.
    assert mount["bind"]["create_host_path"] is False

    env = compose["services"]["voscus"]["environment"]
    assert env["VOSCUS_POLICY_PATH"].startswith("/app/policies/")


def test_compose_defines_healthcheck():
    healthcheck = _compose()["services"]["voscus"]["healthcheck"]
    assert healthcheck["test"][0] == "CMD"
    command = " ".join(healthcheck["test"])
    # A readiness check, not liveness-only: it must make a real HTTP
    # request to /health AND require status ok + policy.loaded.
    assert "/health" in command
    assert "urllib.request" in command
    assert "'ok'" in command or '"ok"' in command
    assert "policy" in command and "loaded" in command


def test_compose_defines_exactly_the_expected_services():
    """One web service and one reconciler — no more.

    This previously asserted a single service on the grounds that "exactly one
    application service may write the SQLite database". That constraint was
    correct while connections set only `PRAGMA foreign_keys` (audit P1-21): a
    second writer was genuinely unsafe. The substrate now applies WAL and
    busy_timeout to every connection and the reconciler is a deliberate second
    writer, proven by tests/test_sqlite_substrate.py's real two-process
    contention test. The invariant that still holds — and that this test now
    pins — is that the set of writers is exactly these two, and neither is
    replicated.
    """
    compose = _compose()
    assert sorted(compose["services"].keys()) == ["voscus", "voscus-reconciler"]
    for service in compose["services"].values():
        replicas = service.get("deploy", {}).get("replicas", 1)
        assert replicas == 1


def test_only_the_web_service_serves_http():
    """The reconciler must not expose a port; it is not a network service."""
    compose = _compose()
    assert "ports" in compose["services"]["voscus"]
    assert "ports" not in compose["services"]["voscus-reconciler"]


def test_reconciler_shares_the_web_service_data_volume():
    """Both processes must work on the same database file."""
    compose = _compose()
    web = compose["services"]["voscus"]["volumes"]
    reconciler = compose["services"]["voscus-reconciler"]["volumes"]

    def _named_mounts(volumes):
        found = set()
        for entry in volumes:
            if isinstance(entry, str) and entry.startswith("voscus_data:"):
                found.add(entry.split(":")[1])
        return found

    assert _named_mounts(web) == _named_mounts(reconciler) == {"/app/data"}


def test_reconciler_healthcheck_is_sweep_based_not_liveness():
    """A hung-but-running process must fail the probe."""
    service = _compose()["services"]["voscus-reconciler"]
    test = service["healthcheck"]["test"]
    joined = " ".join(test) if isinstance(test, list) else str(test)
    assert "voscus.reconcile" in joined
    assert "--health" in joined
    assert "--max-sweep-age" in joined


def test_reconciler_runs_the_loop_not_a_one_shot():
    """A one-shot command is not automatic recovery."""
    command = _compose()["services"]["voscus-reconciler"]["command"]
    joined = " ".join(command) if isinstance(command, list) else str(command)
    assert "--loop" in joined
    assert "--once" not in joined


def test_reconciler_does_not_hardcode_secrets():
    env = _compose()["services"]["voscus-reconciler"].get("environment", {})
    for key, value in env.items():
        if key.startswith("VOSCUS_") and "${" in str(value):
            assert str(value).endswith("}"), key
    assert "VOSCUS_ADMIN_KEY" not in env, (
        "the reconciler needs no admin credential"
    )
    assert env["VOSCUS_GITHUB_TOKEN"] == "${VOSCUS_GITHUB_TOKEN:-}"
    assert env["VOSCUS_GITHUB_ALLOWED_REPOSITORIES"] == (
        "${VOSCUS_GITHUB_ALLOWED_REPOSITORIES:-}"
    )


def test_compose_does_not_enable_debug_or_env_file():
    service = _compose()["services"]["voscus"]
    assert "env_file" not in service
    assert "FLASK_DEBUG" not in service.get("environment", {})
    assert "FLASK_DEBUG" not in _COMPOSE_FILE.read_text(encoding="utf-8")


def test_compose_does_not_hardcode_secrets():
    env = _compose()["services"]["voscus"]["environment"]
    for key in (
        "VOSCUS_ADMIN_KEY", "VOSCUS_OPERATOR_KEYS", "VOSCUS_AGENT_KEYS",
        "VOSCUS_GITHUB_WEBHOOK_SECRET",
        "VOSCUS_GITHUB_TOKEN", "VOSCUS_GITHUB_ALLOWED_REPOSITORIES",
    ):
        value = env[key]
        assert value.startswith("${") and value.endswith("}"), (
            f"{key} must be an interpolation, never a literal value"
        )
        assert value.endswith(":-}"), f"{key} must default to empty, got {value!r}"


# ---------------------------------------------------------------------------
# .dockerignore (static)
# ---------------------------------------------------------------------------


def test_dockerignore_excludes_databases_and_secrets():
    lines = _dockerignore_lines()
    for required in (".git", "data", "*.db", ".env"):
        assert required in lines, f".dockerignore must exclude {required!r}"


def test_dockerignore_keeps_required_migrations_and_policies():
    lines = _dockerignore_lines()
    forbidden = {"src", "src/", "policies", "policies/", "wsgi.py",
                 "requirements.txt", "examples", "examples/", "*.sql", "*.yaml", "*.yml"}
    excluded = forbidden.intersection(lines)
    assert not excluded, f".dockerignore must not exclude required files: {sorted(excluded)}"


# ---------------------------------------------------------------------------
# examples/action.json (static — validates the container CLI workflow's
# input WITHOUT Docker, since integration tests skip on daemonless hosts)
# ---------------------------------------------------------------------------


def test_example_action_json_is_valid_canonical_action():
    data = json.loads(_EXAMPLE_ACTION.read_text(encoding="utf-8"))
    action = Action.from_dict(data)
    assert action.agent_id == "agent-1"
    assert action.action_type == "code_write"


# ---------------------------------------------------------------------------
# Deployment documentation regressions (static)
# ---------------------------------------------------------------------------


def test_deployment_docs_do_not_assume_unprefixed_volume_name():
    """The physical volume is created project-prefixed
    (<project>_voscus_data) — a bare `-v voscus_data:` mount would touch
    or create the WRONG volume."""
    for doc in (_DEPLOYMENT_DOC, _README):
        assert "-v voscus_data:" not in doc.read_text(encoding="utf-8"), doc


def test_deployment_docs_backup_does_not_copy_from_removed_container():
    """`docker compose run --rm` deletes the one-off container — and the
    archive inside it — the moment the command exits, so a later
    `docker cp` from it cannot work."""
    backup_section = _extract_section(
        _DEPLOYMENT_DOC.read_text(encoding="utf-8"), "## Backup"
    )
    assert "docker cp" in backup_section
    assert "docker compose run --rm" not in backup_section


def test_deployment_docs_upgrade_preserves_data_volume():
    upgrade_section = _extract_section(
        _DEPLOYMENT_DOC.read_text(encoding="utf-8"), "## Upgrading"
    )
    assert "down --remove-orphans" in upgrade_section
    assert "down -v" not in upgrade_section
    assert "down --volumes" not in upgrade_section


def test_deployment_docs_build_before_volume_repair():
    """The renamed voscus service has no image when the upgrade's
    ownership-repair `run` executes — the build must come first (and a
    failed build then aborts the upgrade before the volume is touched).
    Inspect only the upgrade section: unrelated build examples elsewhere
    in the document must not produce a false pass."""
    upgrade_section = _extract_section(
        _DEPLOYMENT_DOC.read_text(encoding="utf-8"), "## Upgrading"
    )
    build_index = upgrade_section.index("docker compose build voscus")
    repair_index = upgrade_section.index(
        "docker compose run --rm --no-deps --user root voscus"
    )
    assert build_index < repair_index


# ---------------------------------------------------------------------------
# Docker integration tests — skip cleanly without a reachable daemon
# ---------------------------------------------------------------------------


def _docker_ready() -> bool:
    """True only when the Docker DAEMON is reachable and the compose plugin
    works — the CLI existing on PATH is not enough."""
    if shutil.which("docker") is None:
        return False
    try:
        info = subprocess.run(
            ["docker", "info"], capture_output=True, timeout=30, check=False,
            stdin=subprocess.DEVNULL,
        )
        if info.returncode != 0:
            return False
        compose = subprocess.run(
            ["docker", "compose", "version"], capture_output=True, timeout=30,
            check=False, stdin=subprocess.DEVNULL,
        )
        return compose.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


_DOCKER_READY = _docker_ready()

# Test-only operator credential for the disposable compose stack. Never a real
# secret and never written into docker-compose.yml, which keeps every credential
# as an empty-defaulted interpolation.
_TEST_OPERATOR_ID = "docker-test-operator"
_TEST_OPERATOR_KEY = "docker-test-operator-key"  # nosec B105 - disposable fixture


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _scrubbed_env() -> dict[str, str]:
    """os.environ minus every inherited VOSCUS_* value and every
    Compose-control variable that could redirect the tests to a different
    project or compose file."""
    return {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("VOSCUS_") and key not in _COMPOSE_CONTROL_VARS
    }


@pytest.fixture(scope="module", name="docker_ctx")
def fixture_docker_ctx(tmp_path_factory):
    """Base compose invocation context: explicit file, unique project name,
    test-safe env file, scrubbed environment, repo-root cwd."""
    tmp = tmp_path_factory.mktemp("voscus-docker-test")
    port = _free_port()
    env_file = tmp / "test.env"
    # A named operator credential, not the shared legacy admin key: approval
    # commands reach the authenticated API, and without an operator configured
    # the API answers 503 admin_key_not_configured.
    env_file.write_text(
        f"VOSCUS_HTTP_PORT={port}\n"
        "VOSCUS_ADMIN_KEY=\n"
        f"VOSCUS_OPERATOR_KEYS={_TEST_OPERATOR_ID}={_TEST_OPERATOR_KEY}\n"
        "VOSCUS_AGENT_KEYS=\n"
        "VOSCUS_GITHUB_WEBHOOK_SECRET=\n"
        # Required for cursor pagination: GET /approvals is cursor-only, so an
        # unset key makes it 503 rather than serve a page it cannot continue.
        "VOSCUS_CURSOR_SIGNING_KEY=docker-test-cursor-signing-key-32b\n",
        encoding="utf-8",
    )
    return {
        "base": [
            "docker", "compose",
            "-f", str(_COMPOSE_FILE),
            "-p", f"voscus-test-{uuid4().hex[:8]}",
            "--env-file", str(env_file),
        ],
        "env": _scrubbed_env(),
        "port": port,
    }


def _compose_run(ctx, args, timeout=180):
    # Explicit UTF-8 with replacement: text=True alone decodes with the Windows
    # ANSI codepage, and Docker's build output contains bytes cp1252 cannot map.
    # That raised UnicodeDecodeError inside subprocess's reader thread, which
    # surfaces only as a warning while the captured output is lost entirely --
    # so an assertion about stdout/stderr could be judging nothing at all.
    return subprocess.run(
        ctx["base"] + args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
        cwd=str(_REPO_ROOT),
        env=ctx["env"],
        stdin=subprocess.DEVNULL,
    )


@pytest.fixture(scope="module", name="compose_config_result")
def fixture_compose_config_result(docker_ctx):
    """Validated separately from (and before) the stack fixture, so an
    invalid compose file fails through test_compose_config_is_valid with
    Compose's real error rather than an opaque fixture-setup crash."""
    return _compose_run(docker_ctx, ["config", "-q"], timeout=60)


@pytest.fixture(scope="module", name="compose_stack")
def fixture_compose_stack(docker_ctx, compose_config_result):
    if compose_config_result.returncode != 0:
        pytest.skip("compose config invalid — see test_compose_config_is_valid")
    try:
        build = _compose_run(docker_ctx, ["build"], timeout=900)
        if build.returncode != 0:
            pytest.fail(f"docker compose build failed:\n{build.stderr[-3000:]}")
        up = _compose_run(docker_ctx, ["up", "-d"], timeout=180)
        if up.returncode != 0:
            pytest.fail(f"docker compose up failed:\n{up.stderr[-3000:]}")
        yield docker_ctx
    finally:
        _compose_run(docker_ctx, ["down", "-v", "--remove-orphans"], timeout=180)


def _wait_for_healthy(ctx, timeout=120) -> None:
    if ctx.get("healthy"):
        return
    container = _compose_run(ctx, ["ps", "-q", "voscus"], timeout=60).stdout.strip()
    assert container, "voscus container is not running"
    status = "unknown"
    deadline = time.time() + timeout
    while time.time() < deadline:
        inspect = subprocess.run(
            ["docker", "inspect", "--format", "{{.State.Health.Status}}", container],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=30, check=False, env=ctx["env"],
            stdin=subprocess.DEVNULL,
        )
        status = inspect.stdout.strip()
        if status == "healthy":
            ctx["healthy"] = True
            return
        time.sleep(2)
    pytest.fail(f"container never became healthy; last status: {status!r}")


@pytest.mark.docker
@pytest.mark.skipif(not _DOCKER_READY, reason="Docker daemon not reachable")
class TestDockerIntegration:
    """Builds and starts the stack once (module-scoped fixture) under an
    isolated project name, then exercises it end to end."""

    def test_compose_config_is_valid(self, compose_config_result):
        assert compose_config_result.returncode == 0, compose_config_result.stderr

    def test_docker_image_builds(self, compose_stack):
        images = _compose_run(compose_stack, ["images", "--quiet", "voscus"], timeout=60)
        assert images.returncode == 0
        assert images.stdout.strip(), "built image not found"

    def test_container_healthcheck_passes(self, compose_stack):
        _wait_for_healthy(compose_stack)

    def test_container_serves_health_endpoint(self, compose_stack):
        _wait_for_healthy(compose_stack)
        with urllib.request.urlopen(
            f"http://127.0.0.1:{compose_stack['port']}/health", timeout=5
        ) as response:
            assert response.status == 200
            body = json.load(response)
        assert body["status"] == "ok"
        assert body["policy"]["loaded"] is True

    def test_fresh_data_volume_is_writable_by_runtime_user(self, compose_stack):
        """Directly pins the fresh-volume ownership behavior the original
        deployment bug violated. Runs as the DEFAULT non-root user."""
        _wait_for_healthy(compose_stack)  # API boot creates voscus.db
        snippet = (
            "import pathlib; d = pathlib.Path('/app/data');"
            "p = d / 'writability-probe.tmp';"
            "p.write_text('ok', encoding='utf-8');"
            "assert p.read_text(encoding='utf-8') == 'ok';"
            "p.unlink();"
            "assert (d / 'voscus.db').exists()"
        )
        result = _compose_run(
            compose_stack,
            ["run", "--rm", "--no-deps", "voscus", "python", "-c", snippet],
        )
        assert result.returncode == 0, result.stderr[-2000:]

    def test_container_cli_evaluate_runs(self, compose_stack):
        result = _compose_run(
            compose_stack,
            ["run", "--rm", "--no-deps", "voscus",
             "python", "-m", "voscus", "evaluate",
             "--action-json", "/app/examples/action.json"],
        )
        assert result.returncode == 0, result.stderr[-2000:]
        assert "Decision:" in result.stdout

    def test_container_cli_approvals_reaches_the_authenticated_api(self, compose_stack):
        """`approvals list` is an API client now, not a database reader.

        Approval administration moved behind the authenticated HTTP API, so the
        containerised CLI needs a Voscus API URL and a named operator credential
        — the mounted database alone is no longer enough, and the command fails
        with a configuration error without them (covered below). Reaching the
        service by its Compose DNS name also proves the published loopback port
        is not the only route in.
        """
        _wait_for_healthy(compose_stack)
        result = _compose_run(
            compose_stack,
            ["run", "--rm", "--no-deps",
             "-e", "VOSCUS_API_URL=http://voscus:5000",
             "-e", f"VOSCUS_OPERATOR_KEY={_TEST_OPERATOR_KEY}",
             "voscus", "python", "-m", "voscus", "approvals", "list"],
        )
        assert result.returncode == 0, result.stderr[-2000:]
        assert "No pending approvals." in result.stdout, result.stdout[-2000:]

    def test_container_cli_approvals_fails_closed_without_an_operator_credential(
        self, compose_stack,
    ):
        """No credential means no approval administration, and a clear reason.

        This is the failure the mounted-database-only invocation used to hit
        silently; pinning it keeps the requirement visible instead of it looking
        like a broken container.
        """
        _wait_for_healthy(compose_stack)
        result = _compose_run(
            compose_stack,
            ["run", "--rm", "--no-deps",
             "-e", "VOSCUS_API_URL=http://voscus:5000",
             "voscus", "python", "-m", "voscus", "approvals", "list"],
        )
        assert result.returncode != 0
        assert "VOSCUS_OPERATOR_KEY is required" in result.stderr, result.stderr[-2000:]

    def test_container_cli_audit_runs_against_mounted_database(self, compose_stack):
        _wait_for_healthy(compose_stack)
        result = _compose_run(
            compose_stack,
            ["run", "--rm", "--no-deps", "voscus",
             "python", "-m", "voscus", "audit", "log"],
        )
        assert result.returncode == 0, result.stderr[-2000:]
