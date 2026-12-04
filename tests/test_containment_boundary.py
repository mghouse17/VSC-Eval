"""Production containment profile and negative authority regressions."""

from __future__ import annotations

import ast
import json
import os
import hashlib
import socket
import subprocess
from pathlib import Path
from uuid import uuid4

import pytest
import yaml

from scripts import containment_evidence as evidence
from scripts import containment_probe
from tests.docker_support import (
    release_image_compose_args,
    release_images_enabled,
    require_docker,
)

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
    """Credential-bearing services receive exactly their own paths.

    The allowlist itself, and the default-deny that terminates it, are checked
    against the action catalog in ``tests/test_router_contract.py``. What this
    test pins is narrower and belongs here: no path outside the provider's own
    set reaches the service holding the GitHub token, and none outside Git's set
    reaches the service holding the Git credential.
    """
    config = _ROUTER_CONFIG.read_text(encoding="utf-8")
    assert "location = /github/operations" in config
    assert "location ^~ /recovery/" in config
    assert "location = /approvals" in config
    assert "location ^~ /approvals/" in config
    assert "location = /projects" in config
    assert "location ^~ /projects/" in config
    assert config.count("proxy_pass http://voscus-provider-gateway:5000") == 6
    assert "location = /git/operations" in config
    assert config.count("proxy_pass http://voscus-git-transport:5000") == 1
    assert "proxy_pass http://voscus:5000" in config


def test_the_router_no_longer_proxies_from_its_terminal_location():
    """The catch-all that made every backend route agent-reachable is gone.

    Asserted here as well as in the router contract test because this module is
    the containment proof: the old ``location / { proxy_pass ... }`` is precisely
    what let the sandboxed agent reach ``/admin/reload-policy``, and a regression
    to it must fail the containment suite, not only the router suite.
    """
    config = _ROUTER_CONFIG.read_text(encoding="utf-8")
    terminal = config[config.rindex("location /"):]
    assert "return 404;" in terminal
    assert "proxy_pass" not in terminal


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
    # The ordinary unit tests run in the sharded `test` job; `lint-test-build` is
    # the stable required-check name that gates on it.
    ordinary_steps = workflow["jobs"]["test"]["steps"]
    ordinary_test = next(step for step in ordinary_steps if step["name"].startswith("Test"))
    assert "not docker" in ordinary_test["run"]
    gate = workflow["jobs"]["lint-test-build"]
    assert {"scope", "lint", "test", "coverage", "docker-build"} <= set(gate["needs"])
    assert "docker-containment" not in gate["needs"]  # the proof stays its own job
    assert gate["if"] == "always()"  # a failed dependency must not skip the gate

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


@pytest.mark.docker
def test_containment_compose_is_accepted_by_docker(tmp_path):
    require_docker()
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


# ---------------------------------------------------------------------------
# Live-proof helpers (PR4 stage 6)
# ---------------------------------------------------------------------------


def _probe_report(stdout: str) -> dict:
    """Parse the probe's single JSON line.

    The probe prints exactly one JSON object; anything Docker interleaves around
    it (build noise, warnings) is discarded by taking the last parseable line.
    Failing to find one is an assertion failure, never a silently empty dict —
    an unparseable report would otherwise let every downstream `.get()` degrade
    into a vacuous pass.
    """
    for line in reversed(stdout.strip().splitlines()):
        candidate = line.strip()
        if candidate.startswith("{"):
            return json.loads(candidate)
    raise AssertionError(f"probe emitted no JSON report:\n{stdout[-2000:]}")


def _assert_runtime_isolation(run, project: str, evidence_dir: Path) -> None:
    """Attest the RUNNING containers, not the YAML that asked for them.

    Static Compose parsing is checked elsewhere in this module. It proves what
    was requested; only ``docker inspect`` proves what Docker built. A merge
    order, a stale image, a daemon-level default or an operator's `-f` override
    can all make the two differ, and the container is what an attacker meets.

    The security invariants are NOT restated here. ``build_attestation`` calls
    ``validate_runtime_attestation``, which enforces read-only roots, dropped
    capabilities, no-new-privileges, host-namespace refusal, exact networks,
    exact mount destination/type/logical-source/mode, loopback-only publication,
    the single Git-metadata writer and per-role credential separation -- all
    derived from the same ``EXPECTED`` declaration the topology validator uses.
    Asserting them a second time here would be two copies of one invariant, and
    the copies would drift.

    What remains below is only what the artifact deliberately cannot carry: that
    the containers exist at all, and that the project Docker reports is the one
    this test started.
    """
    inspected = subprocess.run(
        ["docker", "inspect", "--format", "{{json .}}",
         f"{project}-voscus-1", f"{project}-voscus-provider-gateway-1",
         f"{project}-voscus-git-transport-1", f"{project}-voscus-router-1"],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=60, check=False, stdin=subprocess.DEVNULL,
    )
    assert inspected.returncode == 0, inspected.stderr[-2000:]
    containers = [
        json.loads(line) for line in inspected.stdout.splitlines() if line.strip()
    ]
    assert len(containers) == 4, "not every expected container is running"

    # Constructing the attestation IS the assertion: build_attestation refuses to
    # produce a document that violates any runtime invariant, so a weakened
    # container fails here with the specific finding rather than silently
    # producing evidence that a later job would have to catch.
    #
    # The raw inspect output carries Config.Env and would leak every credential;
    # the attestation reconstructs only the security fields.
    attestation = evidence.build_attestation(containers)

    # The one fact the artifact cannot self-check: that the project it names is
    # the project this test actually brought up.
    assert attestation["project"] == project, attestation["project"]

    evidence.write_evidence(evidence_dir / "runtime-attestation.json", attestation)
    evidence.write_evidence(
        evidence_dir / "image-identity.json",
        evidence.build_image_identity(attestation),
    )


def _assert_workspace_content(exec_python, relative_path: str, expected: str) -> None:
    """The bytes landed, observed from the container that owns the workspace.

    Content is compared exactly rather than merely checking existence: the
    approved overwrite must be distinguishable from the create that preceded it,
    or the second assertion would be satisfied by the first write's effect.
    """
    exec_python(
        "voscus",
        "import sys; from pathlib import Path; "
        "target=Path('/workspace', sys.argv[1]); "
        "raise SystemExit(0 if target.is_file() and "
        "target.read_text(encoding='utf-8') == sys.argv[2] else 1)",
        relative_path, expected,
    )


_LINEAGE_QUERY = """
import sqlite3, sys
approval_id = sys.argv[1]
conn = sqlite3.connect("file:/app/data/voscus.db?mode=ro", uri=True)
row = conn.execute(
    "SELECT execution_id, action_id, decision_id, status FROM executions "
    "WHERE approval_id = ?", (approval_id,),
).fetchall()
if len(row) != 1:
    raise SystemExit(f"expected exactly one execution for the approval, found {len(row)}")
execution_id, action_id, decision_id, status = row[0]
problems = []
if not execution_id:
    problems.append("no execution id")
if status != "succeeded":
    problems.append(f"execution status is {status}")
if conn.execute(
    "SELECT COUNT(*) FROM actions WHERE action_id = ?", (action_id,)
).fetchone()[0] != 1:
    problems.append("the action row is missing")
decision = conn.execute(
    "SELECT decision FROM decisions WHERE decision_id = ?", (decision_id,)
).fetchone()
if decision is None:
    problems.append("the decision row is missing")
elif decision[0] != "ESCALATE":
    problems.append(f"decision was {decision[0]}, expected ESCALATE")
escalation = conn.execute(
    "SELECT status, decision_id, reviewer FROM escalations WHERE escalation_id = ?",
    (approval_id,),
).fetchone()
if escalation is None:
    problems.append("the escalation row is missing")
else:
    if escalation[0] != "approved":
        problems.append(f"escalation status is {escalation[0]}")
    if escalation[1] != decision_id:
        problems.append("the escalation belongs to a different decision")
    if not escalation[2]:
        problems.append("the approval carries no reviewer provenance")
if conn.execute(
    "SELECT COUNT(*) FROM audit_log WHERE action_id = ?", (action_id,)
).fetchone()[0] == 0:
    problems.append("no audit entries for the action")
if conn.execute(
    "SELECT COUNT(*) FROM audit_log WHERE escalation_id = ?", (approval_id,)
).fetchone()[0] == 0:
    problems.append("the approval resolution was not audited")
if problems:
    raise SystemExit("; ".join(problems))
"""


def _assert_lineage(exec_python, approval_id: str) -> None:
    """Action -> Decision -> Approval -> Execution -> audit, read from the ledger.

    Queried inside the workspace container, which is the only place the database
    is mounted. The pivot is the APPROVAL the operator resolved, not anything the
    agent reported: every other identifier is chained out of the server's own
    rows from there, so the agent cannot have fabricated the lineage it is being
    credited with. Requiring exactly one execution for that approval is also
    where PR2's single-use guarantee shows up in the live proof.
    """
    exec_python("voscus", _LINEAGE_QUERY, approval_id)


# Must match docker-compose.containment.yml's VOSCUS_PROJECT_ID default and the
# agent id the secrets fixture writes into VOSCUS_AGENT_KEYS_SECRET_FILE.
_CONTAINMENT_PROJECT = "contained-project"
_CONTAINMENT_AGENT_ID = "contained-agent"


def _provision_project(run, project_key: str, agent_id: str) -> None:
    """Provision the Project the sandboxed agent will present a key for.

    Phase 2 removed implicit Project creation, so a Project must exist
    before any agent can open a session under its key
    (docs/phase2-scope.md 10.2).

    Done by the OPERATOR, and not doable by the agent: POST /projects is
    operator-only and the agent's key is rejected on every operator route
    (tests/test_router_contract.py). The sandbox holds no database, no
    operator credential, and no way to provision for itself -- which is the
    containment property this proof exists to demonstrate, so the setup
    must respect it rather than reach around it.

    The call goes to the provider gateway, the only role serving this API.
    Every service mounts the same voscus_data volume, so the workspace
    executor that serves /sessions reads the row written here.

    No try/except in the remote snippet: an HTTPError exits non-zero and
    its traceback (status included) lands in the captured stderr below.
    """
    provision = (
        "import json, sys, urllib.request; "
        "body=json.dumps({'project_key': sys.argv[1], "
        "'name': 'containment proof', "
        "'grant_agent_ids': [sys.argv[2]]}).encode(); "
        "request=urllib.request.Request("
        "'http://voscus-provider-gateway:5000/projects', data=body, "
        "headers={'Content-Type': 'application/json', "
        "'X-Voscus-Admin-Key': 'operator-test-key', "
        "'Idempotency-Key': 'containment-project-v1'}, method='POST'); "
        "urllib.request.urlopen(request, timeout=10).read()"
    )
    result = run(
        ["exec", "-T", "voscus-provider-gateway", "python", "-c", provision,
         project_key, agent_id],
        timeout=60,
    )
    assert result.returncode == 0, (
        "operator project provisioning failed | stdout: "
        + result.stdout[-1500:] + " | stderr: " + result.stderr[-1500:]
    )


def _approve(run, approval_id: str) -> None:
    """Resolve the escalation with the OPERATOR credential.

    Deliberately not done by the agent, and not doable by it: the agent's key is
    rejected on every operator route (tests/test_router_contract.py). The call
    goes through the provider gateway, which is the only role that serves the
    approvals API.
    """
    approve = (
        "import json, sys, urllib.error, urllib.request; "
        "request=urllib.request.Request("
        "'http://voscus-provider-gateway:5000/approvals/'+sys.argv[1]+'/approve', "
        "data=json.dumps({'reason': 'containment proof'}).encode(), "
        "headers={'Content-Type': 'application/json', "
        "'X-Voscus-Admin-Key': 'operator-test-key'}, method='POST')"
        "\ntry:\n body=urllib.request.urlopen(request, timeout=10).read()"
        "\nexcept urllib.error.HTTPError as exc:\n "
        "raise SystemExit(f'approve failed {exc.code}: {exc.read()[:400]!r}')"
    )
    result = run(
        ["exec", "-T", "voscus-provider-gateway", "python", "-c", approve, approval_id],
        timeout=60,
    )
    assert result.returncode == 0, (
        f"operator approval failed\nstdout:\n{result.stdout[-2000:]}\n"
        f"stderr:\n{result.stderr[-2000:]}"
    )



def _capture_effective_topology(base, env, evidence_dir: Path) -> None:
    """Persist the topology this proof is about to start — not a reconstruction.

    Generating it separately, from different secrets, after the fact would attest
    to a configuration the proof never ran. So it is produced here from the exact
    same Compose files, profile, project and environment, and validated BEFORE
    redaction, which is what proves Phase 1 enforcement is active in the very
    stack being brought up.

    Only the redacted document is retained, so ``validated_source_sha256`` is
    provenance recorded by this proof rather than independently verifiable
    evidence. That is stated in the artifact and again in the release manifest.
    """
    result = subprocess.run(
        [*base, "config", "--format", "json"],
        cwd=_ROOT, env=env, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=120, check=False, stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 0, result.stderr[-2000:]
    source = result.stdout
    topology = json.loads(source)

    findings = evidence.topology_validator.validate(topology)
    assert findings == [], f"the topology under test is non-conforming: {findings}"

    redacted = evidence.redact_topology(topology)
    retained = evidence.write_evidence(
        evidence_dir / "effective-topology.json", redacted
    )
    evidence.write_evidence(
        evidence_dir / "topology-validation.json",
        evidence.build_topology_validation(
            findings=findings,
            source_sha256=hashlib.sha256(source.encode("utf-8")).hexdigest(),
            retained_sha256=hashlib.sha256(retained.read_bytes()).hexdigest(),
        ),
    )

@pytest.mark.docker
def test_contained_agent_runtime_proves_negative_authority(tmp_path):
    require_docker()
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
        "docker-compose.containment.yml", *release_image_compose_args(),
        "--profile", "containment", "-p", project,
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

    # Recreated empty. A stale artifact from an earlier run is gitignored and
    # would otherwise satisfy a completeness check without this run having
    # produced it.
    evidence_dir = evidence.reset_evidence_directory(_ROOT)
    assert not any(evidence_dir.iterdir()), "capture started with stale evidence"

    try:
        # Before anything starts: the topology that is about to start.
        _capture_effective_topology(base, env, evidence_dir)

        image_services = [
            "voscus", "voscus-provider-gateway", "voscus-git-transport",
            "voscus-agent-sandbox",
        ]
        if release_images_enabled():
            image_result = run(["pull", *image_services, "voscus-router"])
        else:
            image_result = run(["build", *image_services])
        assert image_result.returncode == 0, image_result.stderr[-3000:]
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

        # Runtime attestation, from `docker inspect` on the RUNNING containers.
        # Static YAML says what was asked for; this says what Docker actually
        # built, which is the only thing an attacker would be constrained by.
        _assert_runtime_isolation(run, project, evidence_dir)

        # The agent cannot mint its own Project, so the operator provisions it
        # first — exactly what a real deployment does before an agent connects.
        _provision_project(run, _CONTAINMENT_PROJECT, _CONTAINMENT_AGENT_ID)

        probe = run(["run", "--rm", "--no-deps", "voscus-agent-sandbox"], timeout=120)
        assert probe.returncode == 0, probe.stderr[-3000:]
        assert '"containment": "verified"' in probe.stdout
        assert '"broker": "reachable"' in probe.stdout
        assert '"authenticated_sdk_workload": "verified"' in probe.stdout

        # --- the positive half: one complete brokered mutation ---------------
        report = _probe_report(probe.stdout)
        evidence.write_evidence(
            evidence_dir / "probe-initial.json",
            evidence.build_probe_evidence(report, "initial"),
        )
        written_path = report["path"]

        # A create is graded WARN and applied with no human in the loop; the
        # overwrite of that same file is escalated by fs-approval-overwrite.
        # Both gradings are asserted because both are the governed path, and a
        # broker that escalated everything would be as wrong as one that
        # escalated nothing.
        assert report["brokered_create"] == "applied", report
        assert report["create_decision"] == "WARN", report
        _assert_workspace_content(exec_python, written_path, "brokered-by-voscus")

        assert report["brokered_overwrite"] == "approval_pending", (
            "the overwrite was not escalated; the path under test is not the "
            f"governed one: {report}"
        )
        approval_id = report["approval_id"]
        assert approval_id, report

        # Resolved with the OPERATOR credential, through the provider gateway.
        # The agent cannot do this, and tests/test_router_contract.py proves its
        # key is rejected on every one of these routes.
        _approve(run, approval_id)

        approved = run(
            ["run", "--rm", "--no-deps",
             "-e", f"VOSCUS_CONTAINMENT_APPROVAL_ID={approval_id}",
             "voscus-agent-sandbox"],
            timeout=120,
        )
        assert approved.returncode == 0, approved.stderr[-3000:]
        applied = _probe_report(approved.stdout)
        evidence.write_evidence(
            evidence_dir / "probe-approved.json",
            evidence.build_probe_evidence(applied, "approved"),
        )
        assert applied["brokered_overwrite"] == "applied", applied
        # The approval that authorized this overwrite is the one the pending
        # phase reported, and both artifacts now say so.
        assert applied["approval_id"] == approval_id, applied
        # The create replayed on its fixed idempotency key rather than running a
        # second time -- PR1's guarantee, exercised rather than assumed.
        assert applied["create_operation_id"] == report["create_operation_id"], applied

        # Verified from the TRUSTED side. The agent has no workspace mount and
        # could not have observed -- or produced -- this by any other means.
        _assert_workspace_content(
            exec_python, written_path, "brokered-by-voscus-approved",
        )
        _assert_lineage(exec_python, approval_id)

        # Everything this proof owns is now written. The CI job re-verifies the
        # full set after adding the toolchain and binding documents; asserting
        # here as well means a broken artifact fails the proof that produced it
        # rather than a later job.
        produced = {
            "probe-initial.json", "probe-approved.json",
            "runtime-attestation.json", "image-identity.json",
            "effective-topology.json", "topology-validation.json",
        }
        for name in sorted(produced):
            assert (evidence_dir / name).is_file(), f"{name} was not produced"
            document = json.loads(
                (evidence_dir / name).read_text(encoding="utf-8")
            )
            evidence.VALIDATORS[name](document)
            evidence.scan_for_secrets(document)
    finally:
        run(["down", "-v", "--remove-orphans", "--rmi", "local"], timeout=180)


# ---------------------------------------------------------------------------
# Control-plane outage fixtures and probe (PR3)
# ---------------------------------------------------------------------------

_OUTAGE_OVERLAY = _ROOT / "tests" / "fixtures" / "docker-compose.outage.yml"
_OUTAGE_SINK_DOCKERFILE = _ROOT / "tests" / "fixtures" / "Dockerfile.outage-sink"
_OUTAGE_PROBE = _ROOT / "scripts" / "control_plane_outage_probe.py"
_OUTAGE_SINK = _ROOT / "scripts" / "outage_effect_sink.py"


def _outage_overlay() -> dict:
    return yaml.load(_OUTAGE_OVERLAY.read_text(encoding="utf-8"), Loader=_ComposeLoader)


def test_outage_probe_covers_every_mutation_surface():
    """A silently dropped case would make the outage proof vacuous."""
    source = _OUTAGE_PROBE.read_text(encoding="utf-8")
    for case in (
        "filesystem_write", "shell_run", "git_stage", "github_pull_request",
        "raw_unknown_operation",
    ):
        assert f'"{case}"' in source, f"probe is missing the {case!r} case"
    assert "future_unrecognized_mutation" in source
    # The filesystem route validates `path` BEFORE dispatching on `operation`,
    # so an unknown-operation payload without one never reaches the rejection
    # this case exists to exercise.
    assert "UNKNOWN_OPERATION_PATH" in source
    assert "max_retries=0" in source


def test_outage_probe_has_no_local_execution_path():
    """The probe may only ask; it must be incapable of doing.

    Parsed rather than substring-matched: the module docstring names the very
    things it forbids, so a naive scan would flag its own prose.
    """
    tree = ast.parse(_OUTAGE_PROBE.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    forbidden = imported & {
        "subprocess", "shutil", "socket", "pty", "ctypes", "multiprocessing", "voscus",
    }
    assert not forbidden, f"probe imports {sorted(forbidden)}"
    assert "voscus_sdk" in imported, "the probe must reach Voscus through the SDK"

    called = {
        node.func.attr for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    # It reads its credential and nothing else; it never writes to disk.
    assert "write_text" not in called and "write_bytes" not in called
    assert "system" not in called and "popen" not in called


def test_outage_sink_holds_no_credential_or_authority():
    source = _OUTAGE_SINK.read_text(encoding="utf-8")
    assert "VOSCUS_GITHUB_TOKEN" not in source
    assert "run/secrets" not in source
    sink = _outage_overlay()["services"]["outage-effect-sink"]
    assert "secrets" not in sink
    assert sink["volumes"] == ["outage_evidence:/evidence"]
    assert sink["read_only"] is True
    assert sink["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in sink["security_opt"]
    # cap_drop: ALL removes CAP_NET_BIND_SERVICE, so the low port must be
    # explained by a lowered namespaced sysctl rather than an image default.
    assert sink["sysctls"]["net.ipv4.ip_unprivileged_port_start"] == "0"


def test_outage_sink_is_provider_network_only_and_fixture_scoped():
    sink = _outage_overlay()["services"]["outage-effect-sink"]
    assert list(sink["networks"]) == ["provider_egress"], (
        "the sink must be unreachable from the agent and the control-plane mesh"
    )
    assert sink["networks"]["provider_egress"]["aliases"] == ["api.github.com"]
    assert sink["profiles"] == ["outage"]
    # And it must never appear in a production compose file.
    for path in (_ROOT / "docker-compose.yml", _OVERLAY):
        assert "outage-effect-sink" not in path.read_text(encoding="utf-8")


def test_outage_sink_build_context_is_the_project_root():
    """Compose resolves build contexts against the PROJECT dir, not this file's.

    A `../..` here climbs out of the repo entirely and the build dies with
    "GetFileAttributesEx C:\\tests" — a failure that only appears once a daemon
    is actually available, which is exactly why it is pinned statically.
    """
    build = _outage_overlay()["services"]["outage-effect-sink"]["build"]
    assert build["context"] == "."
    assert build["dockerfile"] == "tests/fixtures/Dockerfile.outage-sink"
    assert (_ROOT / build["dockerfile"]).is_file()


def test_outage_sink_image_prepares_its_evidence_mountpoint():
    """Docker seeds an empty named volume from the image, ownership included."""
    dockerfile = _OUTAGE_SINK_DOCKERFILE.read_text(encoding="utf-8")
    assert "mkdir -p /evidence" in dockerfile
    assert "chown -R sink:sink /evidence" in dockerfile
    assert "USER sink" in dockerfile
    # A TCP health check would append a connection record of its own. Match a
    # DIRECTIVE line, not the word — the comment explains why it is absent.
    directives = [
        line.split(maxsplit=1)[0].upper()
        for line in dockerfile.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert "HEALTHCHECK" not in directives
    assert "COPY src/voscus " not in dockerfile


def test_agent_image_gains_only_the_outage_probe():
    dockerfile = _AGENT_DOCKERFILE.read_text(encoding="utf-8")
    assert "COPY scripts/control_plane_outage_probe.py" in dockerfile
    copies = [line for line in dockerfile.splitlines() if line.startswith("COPY ")]
    assert copies == [
        "COPY src/voscus_sdk /opt/voscus-sdk/voscus_sdk",
        "COPY scripts/containment_probe.py /opt/agent/containment_probe.py",
        "COPY scripts/production_agent_workflow.py /opt/agent/production_agent_workflow.py",
        "COPY scripts/control_plane_outage_probe.py /opt/agent/control_plane_outage_probe.py",
    ]


def test_router_disables_upstream_retries_and_bounds_every_timeout():
    config = _ROUTER_CONFIG.read_text(encoding="utf-8")
    assert "proxy_next_upstream off;" in config
    assert "proxy_connect_timeout 5s;" in config
    assert "proxy_send_timeout 60s;" in config
    assert "proxy_read_timeout 60s;" in config
    # Sized ABOVE each backend's own budget: cutting a request off first would
    # convert a completed mutation into a false UNKNOWN.
    assert "proxy_read_timeout 930s;" in config      # shell max is 900s
    assert "proxy_read_timeout 180s;" in config      # git command max is 120s
    # Directives only: the explanatory comments necessarily use these words.
    directives = [
        line.strip() for line in config.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert not [line for line in directives if line.startswith("upstream ")], (
        "an upstream group would let the router pick a second backend"
    )
    assert not [line for line in directives if "backup" in line], (
        "a fallback upstream would mask an outage"
    )
    # A backend 503 carrying policy_not_loaded must stay distinguishable.
    assert not [line for line in directives if line.startswith("error_page")]


def test_outage_behavior_contract_is_documented_and_linked():
    contract = _ROOT / "docs" / "outage-behavior.md"
    text = contract.read_text(encoding="utf-8").lower()
    for required in (
        "fail closed", "router-health", "pre-dispatch", "unknown",
        "single-use", "proxy_next_upstream off", "69",
    ):
        assert required in text, f"outage contract omits {required!r}"
    for source in (
        _ROOT / "docs" / "deployment.md",
        _ROOT / "docs" / "agent-runtime.md",
        _ROOT / "docs" / "api.md",
        _ROOT / "src" / "voscus_sdk" / "README.md",
    ):
        assert "outage-behavior.md" in source.read_text(encoding="utf-8"), (
            f"{source.name} does not link the outage contract"
        )


def test_phase1_enforcement_contract_is_documented_and_linked():
    """Every claim the boundary makes is stated where a reader will find it.

    The repository convention is that a security-sensitive behaviour must be
    both documented and tested; this is the documented half, held up by a test
    so it cannot quietly rot into a stale description of an older boundary.
    """
    contract = _ROOT / "docs" / "phase1-enforcement-contract.md"
    text = contract.read_text(encoding="utf-8").lower()

    # The invariant and its three bounds -- the bounds are part of the claim, so
    # a document that dropped them would be asserting something stronger.
    for required in (
        "untrusted-agent-initiated",
        "enforcement point, not subjects of it",
        "one governed mutation",
        "read-only",
        "payload provenance",
    ):
        assert required in text, f"the contract omits {required!r}"

    # The surface, the router, and the startup gate.
    for required in (
        "16 external mutations",
        "(http method, flask rule)",
        "default-deny",
        "/admin/reload-policy",
        "voscus_phase1_enforcement",
        "nonconforming",
        "missing provenance is a failure",
    ):
        assert required in text, f"the contract omits {required!r}"

    # What is proven live, and what is explicitly NOT complete. PR5 replaced the
    # flat "external gates" list with a two-level completion table, so the
    # assertions moved with it rather than being dropped.
    for required in (
        "docker inspect",
        "repository-ready",
        "deployment-verified",
        "not fully complete",
        "unavailable",
        # The layering that replaced the impossible mutual reference.
        "release-evidence-manifest.json",
        "deployment-attestation.json",
        "deployment-release-binding.json",
    ):
        assert required in text, f"the contract omits {required!r}"

    for check in ("lint-test-build", "docker-containment", "phase1-release-evidence"):
        assert check in text, f"the contract omits the {check} required check"

    for source in (
        _ROOT / "README.md",
        _ROOT / "docs" / "deployment.md",
    ):
        assert "phase1-enforcement-contract.md" in source.read_text(encoding="utf-8"), (
            f"{source.name} does not link the enforcement contract"
        )


def test_the_admin_reload_migration_is_documented_where_operators_will_look():
    """Closing that route is a behaviour change, not only a fix.

    Operators who reloaded policy through the published port lose that path, so
    the replacement has to be written down in the deployment guide rather than
    only in the contract.
    """
    deployment = (_ROOT / "docs" / "deployment.md").read_text(encoding="utf-8")
    assert "/admin/reload-policy" in deployment
    assert "docker compose exec" in deployment
