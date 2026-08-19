"""The effective-topology validator rejects every way the deployment can weaken.

Two kinds of test live here, and the distinction matters:

*Unit* tests drive ``validate()`` with a synthetic topology built from the same
``EXPECTED`` tables the validator checks against. That construction is admittedly
circular for the *conforming* case, which is why the conforming case proves
almost nothing on its own — it is a control. The load-bearing tests are the
damage cases: each one takes that topology, breaks exactly one property, and
requires a finding naming it.

*Docker* tests are the real proof. They run ``docker compose config`` against the
actual repository files, so the conforming assertion is made against the
deployment rather than against a fixture, and the base-weakening case proves the
central claim — that a change to ``docker-compose.yml`` alone, with the
containment overlay untouched, is caught.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import validate_phase1_containment as validator  # noqa: E402

from tests.docker_support import require_docker  # noqa: E402

_ROOT = Path(__file__).resolve().parents[1]

REQUIRED_SECRET_VARS = (
    "VOSCUS_AGENT_API_KEY_SECRET_FILE",
    "VOSCUS_AGENT_KEYS_SECRET_FILE",
    "VOSCUS_GITHUB_TOKEN_SECRET_FILE",
    "VOSCUS_GIT_HTTPS_TOKEN_SECRET_FILE",
    "VOSCUS_OPERATOR_KEYS_SECRET_FILE",
    "VOSCUS_SHELL_HMAC_KEY_SECRET_FILE",
)


def conforming_topology() -> dict:
    """A synthetic topology that satisfies every declared expectation."""
    services = {}
    for name, spec in validator.EXPECTED.items():
        environment = {}
        if spec.role:
            environment["VOSCUS_SERVICE_ROLE"] = spec.role
        if spec.enforcement == "required":
            environment[validator.ENFORCEMENT_VAR] = "true"
        services[name] = {
            "environment": environment,
            "networks": {network: None for network in spec.networks},
            "secrets": [{"source": source} for source in sorted(spec.secrets)],
            "volumes": [
                {
                    "type": "volume",
                    "source": spec.mount_sources.get(target, target),
                    "target": target,
                    "read_only": read_only,
                }
                for target, read_only in sorted(spec.mounts.items())
            ],
            "ports": [
                {"host_ip": host_ip, "target": port, "published": "5000"}
                for host_ip, port in spec.published
            ],
            "read_only": True,
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
        }
    return {
        "services": services,
        "networks": {
            "agent_control": {"internal": True},
            "broker_mesh": {"internal": True},
            "provider_egress": {},
        },
    }


def test_the_synthetic_conforming_topology_is_accepted():
    """A control only. Its job is to make each damage case attributable."""
    assert validator.validate(conforming_topology()) == []


# ---------------------------------------------------------------------------
# One property broken at a time
# ---------------------------------------------------------------------------


def _mutate(mutation):
    topology = conforming_topology()
    mutation(topology["services"], topology)
    return validator.validate(topology)


def _give_agent_a_workspace(services, _topology):
    services["voscus-agent-sandbox"]["volumes"] = [
        {"type": "volume", "source": "voscus_workspace", "target": "/workspace",
         "read_only": False},
    ]


def _give_agent_the_provider_token(services, _topology):
    services["voscus-agent-sandbox"]["secrets"].append({"source": "github_token"})


def _put_agent_on_the_backend(services, _topology):
    services["voscus-agent-sandbox"]["networks"]["broker_mesh"] = None


def _put_agent_on_provider_egress(services, _topology):
    services["voscus-agent-sandbox"]["networks"]["provider_egress"] = None


def _make_git_metadata_writable_for_the_shell(services, _topology):
    for mount in services["voscus"]["volumes"]:
        if mount["target"] == "/workspace/.git":
            mount["read_only"] = False


def _give_the_workspace_executor_the_github_token(services, _topology):
    services["voscus"]["secrets"].append({"source": "github_token"})


def _mount_the_docker_socket(services, _topology):
    services["voscus"]["volumes"].append({
        "type": "bind", "source": "/var/run/docker.sock",
        "target": "/var/run/docker.sock", "read_only": False,
    })


def _publish_a_backend_port(services, _topology):
    services["voscus"]["ports"] = [
        {"host_ip": "0.0.0.0", "target": 5000, "published": "5000"},
    ]


def _publish_the_router_on_every_interface(services, _topology):
    services["voscus-router"]["ports"] = [
        {"host_ip": "0.0.0.0", "target": 8080, "published": "5000"},
    ]


def _run_privileged(services, _topology):
    services["voscus"]["privileged"] = True


def _share_the_host_pid_namespace(services, _topology):
    services["voscus"]["pid"] = "host"


def _use_host_networking(services, _topology):
    services["voscus-router"]["network_mode"] = "host"


def _drop_read_only_root(services, _topology):
    services["voscus"]["read_only"] = False


def _keep_capabilities(services, _topology):
    services["voscus"]["cap_drop"] = ["NET_RAW"]


def _allow_privilege_escalation(services, _topology):
    services["voscus"]["security_opt"] = []


def _make_the_backend_network_external(_services, topology):
    topology["networks"]["broker_mesh"]["internal"] = False


def _add_an_undeclared_service(services, _topology):
    services["voscus-debug-shell"] = {"read_only": True, "cap_drop": ["ALL"]}


def _swap_the_role_of_a_service(services, _topology):
    services["voscus"]["environment"]["VOSCUS_SERVICE_ROLE"] = "all"


def _drop_a_required_mount(services, _topology):
    services["voscus"]["volumes"] = [
        mount for mount in services["voscus"]["volumes"]
        if mount["target"] != "/workspace/.git"
    ]


def _rebind_policies_to_another_source(services, _topology):
    for mount in services["voscus"]["volumes"]:
        if mount["target"] == "/app/policies":
            mount["source"] = "attacker_policies"


def _make_policies_writable(services, _topology):
    for mount in services["voscus"]["volumes"]:
        if mount["target"] == "/app/policies":
            mount["read_only"] = False


WEAKENINGS = {
    "agent gains a workspace mount": _give_agent_a_workspace,
    "agent gains the provider token": _give_agent_the_provider_token,
    "agent reaches the backend network": _put_agent_on_the_backend,
    "agent reaches provider egress": _put_agent_on_provider_egress,
    "shell can mutate git metadata": _make_git_metadata_writable_for_the_shell,
    "workspace executor holds the github token":
        _give_the_workspace_executor_the_github_token,
    "docker socket is mounted": _mount_the_docker_socket,
    "a backend republishes a port": _publish_a_backend_port,
    "router publishes on every interface": _publish_the_router_on_every_interface,
    "a service runs privileged": _run_privileged,
    "host pid namespace is shared": _share_the_host_pid_namespace,
    "host networking is used": _use_host_networking,
    "read-only root is dropped": _drop_read_only_root,
    "capabilities are retained": _keep_capabilities,
    "privilege escalation is allowed": _allow_privilege_escalation,
    "the backend network becomes external": _make_the_backend_network_external,
    "an undeclared service appears": _add_an_undeclared_service,
    "a service role is swapped": _swap_the_role_of_a_service,
    "a required mount disappears": _drop_a_required_mount,
    "policies are rebound to another source": _rebind_policies_to_another_source,
    "policies become writable": _make_policies_writable,
}


@pytest.mark.parametrize("label", sorted(WEAKENINGS), ids=sorted(WEAKENINGS))
def test_each_weakening_is_rejected(label):
    findings = _mutate(WEAKENINGS[label])
    assert findings, f"{label} was accepted"


def test_the_validator_expects_every_service_the_deployment_declares():
    """Absence must fail as loudly as excess."""
    topology = conforming_topology()
    del topology["services"]["voscus-agent-sandbox"]
    findings = validator.validate(topology)
    assert any("voscus-agent-sandbox" in finding for finding in findings)


def test_agent_authority_is_unprovable_rather_than_assumed_when_absent():
    """A missing agent must never read as "the agent holds nothing"."""
    topology = conforming_topology()
    del topology["services"]["voscus-agent-sandbox"]
    findings = validator.validate(topology)
    assert any("cannot be validated" in finding for finding in findings)


# ---------------------------------------------------------------------------
# Against the real repository files
# ---------------------------------------------------------------------------


@pytest.fixture(name="env_file")
def _env_file(tmp_path):
    """Materialise the secret files the Compose interpolation demands.

    The contents are irrelevant — ``docker compose config`` only resolves the
    paths — but the files must exist, which is exactly the failure mode the
    validator is required to report actionably.
    """
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    lines = ["VOSCUS_GITHUB_ALLOWED_REPOSITORIES=owner/repository"]
    for variable in REQUIRED_SECRET_VARS:
        name = variable.removeprefix("VOSCUS_").removesuffix("_SECRET_FILE").lower()
        path = secrets / name
        path.write_text("placeholder\n", encoding="utf-8")
        lines.append(f"{variable}={path}")
    env = tmp_path / "containment.env"
    env.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return env


@pytest.mark.docker
def test_the_real_deployment_conforms(env_file):
    """The assertion that actually matters: the checked-in files are conforming."""
    require_docker()
    validator.check_compose_supports_json()
    topology = validator.load_topology(env_file=str(env_file))
    assert validator.validate(topology) == []


@pytest.mark.docker
def test_a_base_file_change_alone_is_caught(env_file, tmp_path):
    """The reason this validator reads the EFFECTIVE topology.

    ``docker-compose.containment.yml`` is untouched here. Only a third overlay —
    standing in for a careless edit to the base file — republishes a backend
    port. Validating the raw containment overlay would see nothing wrong, because
    nothing in it changed.
    """
    require_docker()
    weakening = tmp_path / "docker-compose.weakened.yml"
    weakening.write_text(
        "services:\n  voscus:\n    ports:\n      - \"0.0.0.0:5555:5000\"\n",
        encoding="utf-8",
    )
    topology = validator.load_topology(
        env_file=str(env_file),
        compose_files=(*validator.COMPOSE_FILES, str(weakening)),
    )
    findings = validator.validate(topology)
    assert any("publishes" in finding and "voscus:" in finding for finding in findings)


@pytest.mark.docker
def test_missing_interpolation_variables_produce_an_actionable_message():
    """Review R7: ``config`` aborts without the six secret paths."""
    require_docker()
    with pytest.raises(validator.TopologyError) as failure:
        validator.load_topology(env_file=None)
    message = str(failure.value)
    for variable in REQUIRED_SECRET_VARS:
        assert variable in message
    assert "--env-file" in message


# ---------------------------------------------------------------------------
# The declaration itself
# ---------------------------------------------------------------------------


def test_only_the_router_publishes_a_port_and_only_on_loopback():
    publishers = {
        name: spec.published for name, spec in validator.EXPECTED.items()
        if spec.published
    }
    assert publishers == {"voscus-router": (("127.0.0.1", 8080),)}


def test_only_the_git_transport_mounts_git_metadata_writable():
    writers = [
        name for name, spec in validator.EXPECTED.items()
        if spec.mounts.get("/workspace/.git") is False
    ]
    assert writers == ["voscus-git-transport"]


def test_only_the_provider_gateway_and_reconciler_hold_the_github_token():
    holders = sorted(
        name for name, spec in validator.EXPECTED.items()
        if "github_token" in spec.secrets
    )
    assert holders == ["voscus-provider-gateway", "voscus-reconciler"]


def test_the_agent_declares_no_mounts_at_all():
    assert validator.EXPECTED["voscus-agent-sandbox"].mounts == {}


def test_the_validator_reports_findings_as_data_when_asked(capsys, monkeypatch):
    """The CLI's machine-readable mode, used by CI evidence."""
    monkeypatch.setattr(validator, "check_compose_supports_json", lambda: None)
    monkeypatch.setattr(
        validator, "load_topology", lambda **_kwargs: conforming_topology(),
    )
    assert validator.main(["--json"]) == validator.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload == {"conforming": True, "findings": []}


def test_the_cli_exits_nonzero_on_violations(capsys, monkeypatch):
    broken = conforming_topology()
    _publish_a_backend_port(broken["services"], broken)
    monkeypatch.setattr(validator, "check_compose_supports_json", lambda: None)
    monkeypatch.setattr(validator, "load_topology", lambda **_kwargs: broken)
    assert validator.main([]) == validator.EXIT_VIOLATIONS
    assert "violations" in capsys.readouterr().out


def test_the_cli_separates_unusable_from_nonconforming(capsys, monkeypatch):
    """"Docker is unavailable" must never be reported as "the deployment is fine"."""
    def _unusable() -> None:
        raise validator.TopologyError("docker is not on PATH")

    monkeypatch.setattr(validator, "check_compose_supports_json", _unusable)
    assert validator.main([]) == validator.EXIT_UNUSABLE
    assert "cannot validate" in capsys.readouterr().err


def test_deep_copies_do_not_leak_between_cases():
    """The fixture is rebuilt per test; nothing here shares mutable state."""
    first = conforming_topology()
    second = conforming_topology()
    assert first == second
    first["services"]["voscus"]["read_only"] = False
    assert second["services"]["voscus"]["read_only"] is True
    assert copy.deepcopy(second) == conforming_topology()


# ---------------------------------------------------------------------------
# Phase 1 enforcement must be declared, and cannot be disabled or misplaced
# ---------------------------------------------------------------------------

REQUIRED_ENFORCEMENT_SERVICES = frozenset({
    "voscus", "voscus-provider-gateway", "voscus-git-transport",
})
FORBIDDEN_ENFORCEMENT_SERVICES = frozenset({
    "voscus-router", "voscus-reconciler", "voscus-agent-sandbox",
})


def test_the_declared_placement_partitions_every_service():
    """Tri-state, so a new service cannot be added without choosing."""
    required = {
        name for name, spec in validator.EXPECTED.items()
        if spec.enforcement == "required"
    }
    forbidden = {
        name for name, spec in validator.EXPECTED.items()
        if spec.enforcement == "forbidden"
    }
    assert required == REQUIRED_ENFORCEMENT_SERVICES
    assert forbidden == FORBIDDEN_ENFORCEMENT_SERVICES
    assert required | forbidden == set(validator.EXPECTED)


def test_accepted_true_values_mirror_the_application_parser():
    """A validator stricter than create_app would reject an enforcing deployment.

    Read out of ``config._bool_from_env`` rather than restated, so the two cannot
    drift into disagreeing about what "on" means.
    """
    source = (_ROOT / "src" / "voscus" / "config.py").read_text(encoding="utf-8")
    body = source.split("def _bool_from_env", 1)[1].split("def ", 1)[0]
    accepted = {
        value for value in ("1", "true", "yes", "on")
        if f'"{value}"' in body
    }
    assert accepted == set(validator.ENFORCEMENT_TRUE)


@pytest.mark.parametrize("service", sorted(REQUIRED_ENFORCEMENT_SERVICES))
@pytest.mark.parametrize(
    "value", ["false", "0", "", "off", "no", "maybe", "TRUE-ish", " "],
    ids=["false", "zero", "empty", "off", "no", "maybe", "trueish", "space"],
)
def test_a_non_true_enforcement_value_is_rejected(service, value):
    topology = conforming_topology()
    topology["services"][service]["environment"][validator.ENFORCEMENT_VAR] = value
    findings = validator.validate(topology)
    assert any(
        service in finding and validator.ENFORCEMENT_VAR in finding
        for finding in findings
    ), findings


@pytest.mark.parametrize("service", sorted(REQUIRED_ENFORCEMENT_SERVICES))
def test_removing_the_flag_is_rejected_even_when_the_role_is_correct(service):
    """The role is left intact, so only the missing gate can explain the finding."""
    topology = conforming_topology()
    environment = topology["services"][service]["environment"]
    del environment[validator.ENFORCEMENT_VAR]
    assert environment["VOSCUS_SERVICE_ROLE"] == validator.EXPECTED[service].role

    findings = validator.validate(topology)
    assert f"{service}: {validator.ENFORCEMENT_VAR} is not set" in findings


@pytest.mark.parametrize("service", sorted(REQUIRED_ENFORCEMENT_SERVICES))
@pytest.mark.parametrize("value", ["1", "true", "yes", "on", "TRUE", " True "])
def test_every_value_the_application_accepts_is_accepted_here(service, value):
    topology = conforming_topology()
    topology["services"][service]["environment"][validator.ENFORCEMENT_VAR] = value
    assert validator.validate(topology) == []


@pytest.mark.parametrize("service", sorted(FORBIDDEN_ENFORCEMENT_SERVICES))
@pytest.mark.parametrize("value", ["true", "false", "0", ""])
def test_the_flag_on_a_service_that_never_applies_it_is_rejected(service, value):
    """Including "false". An inert flag advertises a gate that is never applied."""
    topology = conforming_topology()
    topology["services"][service]["environment"][validator.ENFORCEMENT_VAR] = value
    findings = validator.validate(topology)
    assert any(
        service in finding and "never applies it" in finding for finding in findings
    ), findings


@pytest.mark.docker
def test_the_real_deployment_activates_enforcement_on_exactly_three_services(env_file):
    """Resolved by Docker, not parsed from YAML by us.

    The base file's local/development topology deliberately leaves the flag
    unset; only this overlay turns it on, so this is the test that proves the
    supported deployment is the enforcing one.
    """
    require_docker()
    topology = validator.load_topology(env_file=str(env_file))
    enabled = {
        name for name, service in topology["services"].items()
        if (service.get("environment") or {}).get(validator.ENFORCEMENT_VAR)
    }
    assert enabled == REQUIRED_ENFORCEMENT_SERVICES
    for name in sorted(enabled):
        raw = topology["services"][name]["environment"][validator.ENFORCEMENT_VAR]
        assert str(raw).strip().lower() in validator.ENFORCEMENT_TRUE
    assert validator.validate(topology) == []


@pytest.mark.docker
def test_the_base_development_topology_is_nonconforming(env_file):
    """Ordinary `docker compose up` must not be mistakable for the enforcing one."""
    require_docker()
    topology = validator.load_topology(
        env_file=str(env_file), compose_files=("docker-compose.yml",),
    )
    voscus = topology["services"]["voscus"]
    assert validator.ENFORCEMENT_VAR not in (voscus.get("environment") or {})
    assert validator.validate(topology), "the development topology validated as conforming"


@pytest.mark.docker
@pytest.mark.parametrize(
    "service", sorted(REQUIRED_ENFORCEMENT_SERVICES),
)
@pytest.mark.parametrize("weakening", ["false", "removed"])
def test_an_overlay_that_disables_or_removes_enforcement_is_rejected(
    env_file, tmp_path, service, weakening,
):
    """A third overlay stands in for a careless edit somebody merges later.

    ``docker-compose.containment.yml`` is untouched, so nothing a raw-YAML check
    reads has changed -- only the merged result has. Compose has no syntax for
    unsetting a variable, so "removed" is expressed the way a real weakening
    would be: an empty value.
    """
    require_docker()
    value = "false" if weakening == "false" else ""
    overlay = tmp_path / f"docker-compose.weaken-{service}-{weakening}.yml"
    overlay.write_text(
        f"""services:
  {service}:
    environment:
      {validator.ENFORCEMENT_VAR}: "{value}"
""",
        encoding="utf-8",
    )
    topology = validator.load_topology(
        env_file=str(env_file),
        compose_files=(*validator.COMPOSE_FILES, str(overlay)),
    )
    findings = validator.validate(topology)
    assert any(
        service in finding and validator.ENFORCEMENT_VAR in finding
        for finding in findings
    ), findings
