#!/usr/bin/env python3
"""Validate the EFFECTIVE Phase 1 containment topology.

This reads ``docker compose ... config --format json`` — the merged, resolved
topology Docker will actually run — and never the raw YAML files. The distinction
is the entire point: the containment guarantees live in an overlay that
neutralises the base file (``ports: !reset []``), so a base-file change can
weaken the deployment without the overlay changing at all. Only the merged result
can be judged. ``tests/test_validate_phase1_containment.py`` proves that with a
third overlay that republishes a port.

The expected deployment below is a hand-written declaration, not something read
back out of the Compose files. A validator that derived its expectations from its
own input would approve whatever it was given.

Usage:

    python scripts/validate_phase1_containment.py --env-file secrets.env

Exit codes: 0 conforming, 1 violations found, 2 the topology could not be loaded.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess  # nosec B404 - fixed argv, never a shell
import sys
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping, Sequence

COMPOSE_FILES: tuple[str, ...] = ("docker-compose.yml", "docker-compose.containment.yml")
CONTAINMENT_PROFILE = "containment"

EXIT_OK = 0
EXIT_VIOLATIONS = 1
EXIT_UNUSABLE = 2

# Variables the Compose files declare with ``:?``. Named here so a failed
# interpolation produces an actionable message instead of Docker's raw error.
REQUIRED_INTERPOLATION_VARS: tuple[str, ...] = (
    "VOSCUS_GITHUB_ALLOWED_REPOSITORIES",
    "VOSCUS_AGENT_API_KEY_SECRET_FILE",
    "VOSCUS_AGENT_KEYS_SECRET_FILE",
    "VOSCUS_GITHUB_TOKEN_SECRET_FILE",
    "VOSCUS_GIT_HTTPS_TOKEN_SECRET_FILE",
    "VOSCUS_OPERATOR_KEYS_SECRET_FILE",
    "VOSCUS_SHELL_HMAC_KEY_SECRET_FILE",
)


# Exactly the values create_app treats as true (config._bool_from_env accepts
# 1/true/yes/on and raises on anything else). Mirrored rather than narrowed to
# the literal "true": a validator that accepted less than the application does
# would reject a deployment that is genuinely enforcing, and one that accepted
# more would pass a deployment that is not.
ENFORCEMENT_TRUE: frozenset[str] = frozenset({"1", "true", "yes", "on"})

ENFORCEMENT_VAR = "VOSCUS_PHASE1_ENFORCEMENT"


@dataclass(frozen=True, kw_only=True)
class ServiceSpec:
    """What one service must be, exactly.

    Every collection is an EXACT expectation rather than a subset: a service that
    gains a network, a secret, or a mount must fail here, not pass because the
    thing it gained happened not to be on a denylist.
    """

    role: str | None = None
    # Tri-state on purpose, never a bool. A boolean default of False reads as
    # "no opinion", which would let VOSCUS_PHASE1_ENFORCEMENT="false" pass on a
    # service that must never carry it at all. Every service must choose.
    enforcement: Literal["required", "forbidden"]
    networks: frozenset[str] = frozenset()
    secrets: frozenset[str] = frozenset()
    # container path -> read_only. Bind sources are absolute host paths that
    # differ per checkout, so sources are matched by basename.
    mounts: Mapping[str, bool] = field(default_factory=dict)
    mount_sources: Mapping[str, str] = field(default_factory=dict)
    published: tuple[tuple[str, int], ...] = ()


EXPECTED: Mapping[str, ServiceSpec] = {
    "voscus": ServiceSpec(
        enforcement="required",
        role="workspace_executor",
        networks=frozenset({"broker_mesh"}),
        secrets=frozenset({"agent_keys", "operator_keys", "shell_hmac_key"}),
        mounts={
            "/app/data": False,
            "/app/policies": True,
            "/workspace": False,
            # READ-ONLY, and load-bearing: this is what makes "an authorized
            # shell cannot mutate Git metadata" a structural fact rather than a
            # policy promise. Only voscus-git-transport mounts it writable.
            "/workspace/.git": True,
        },
        mount_sources={
            "/app/data": "voscus_data",
            "/app/policies": "policies",
            "/workspace": "voscus_workspace",
            "/workspace/.git": "voscus_git_metadata",
        },
    ),
    "voscus-provider-gateway": ServiceSpec(
        enforcement="required",
        role="provider_gateway",
        networks=frozenset({"broker_mesh", "provider_egress"}),
        secrets=frozenset({"agent_keys", "operator_keys", "github_token"}),
        mounts={"/app/data": False, "/app/policies": True},
        mount_sources={"/app/data": "voscus_data", "/app/policies": "policies"},
    ),
    "voscus-git-transport": ServiceSpec(
        enforcement="required",
        role="git_transport_executor",
        networks=frozenset({"broker_mesh", "provider_egress"}),
        secrets=frozenset({"agent_keys", "git_https_token"}),
        mounts={
            "/app/data": False,
            "/app/policies": True,
            "/workspace": False,
            # The sole writable mount of Git metadata in the deployment.
            "/workspace/.git": False,
        },
        mount_sources={
            "/app/data": "voscus_data",
            "/app/policies": "policies",
            "/workspace": "voscus_workspace",
            "/workspace/.git": "voscus_git_metadata",
        },
    ),
    "voscus-router": ServiceSpec(
        enforcement="forbidden",
        networks=frozenset({"agent_control", "broker_mesh"}),
        mounts={"/etc/nginx/nginx.conf": True},
        mount_sources={"/etc/nginx/nginx.conf": "nginx.conf"},
        # The only published port in the entire deployment, loopback-only.
        published=(("127.0.0.1", 8080),),
    ),
    "voscus-reconciler": ServiceSpec(
        enforcement="forbidden",
        networks=frozenset({"provider_egress"}),
        secrets=frozenset({"github_token"}),
        mounts={"/app/data": False},
        mount_sources={"/app/data": "voscus_data"},
    ),
    "voscus-agent-sandbox": ServiceSpec(
        enforcement="forbidden",
        networks=frozenset({"agent_control"}),
        secrets=frozenset({"agent_api_key"}),
        # No mounts at all. No workspace, no .git, no policies, no database —
        # which is what "no alternate mutation authority from the agent
        # container" means concretely.
        mounts={},
    ),
}

# Networks that must have no external connectivity.
INTERNAL_NETWORKS = frozenset({"agent_control", "broker_mesh"})


class TopologyError(RuntimeError):
    """The effective topology could not be produced."""


def _basename(source: str) -> str:
    return source.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def check_compose_supports_json() -> None:
    """Refuse to guess: ``--format json`` is not universally available."""
    if shutil.which("docker") is None:
        raise TopologyError("docker is not on PATH")
    result = subprocess.run(  # nosec B603 - fixed argv, never a shell
        ["docker", "compose", "version", "--format", "json"],
        capture_output=True, text=True, check=False,
        # Never inherit stdin: a validator must not be able to block on it,
        # and under pytest the replaced stdin has no valid OS handle, which
        # fails the spawn outright on Windows.
        stdin=subprocess.DEVNULL,
    )
    if result.returncode != 0:
        raise TopologyError(
            "this docker compose does not support `--format json`; Compose v2.10+ "
            "is required to validate the effective topology"
        )


def load_topology(
    *, env_file: str | None = None, compose_files: Sequence[str] = COMPOSE_FILES,
) -> dict[str, Any]:
    """Ask Docker for the merged topology, or explain precisely why it could not."""
    argv = ["docker", "compose"]
    if env_file:
        argv += ["--env-file", env_file]
    argv += ["--profile", CONTAINMENT_PROFILE]
    for path in compose_files:
        argv += ["-f", path]
    argv += ["config", "--format", "json"]

    result = subprocess.run(  # nosec B603 - fixed argv, never a shell
        argv, capture_output=True, text=True, check=False,
        # Never inherit stdin: a validator must not be able to block on it,
        # and under pytest the replaced stdin has no valid OS handle, which
        # fails the spawn outright on Windows.
        stdin=subprocess.DEVNULL,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        if "interpolat" in detail or "missing a value" in detail:
            raise TopologyError(
                "the Compose files require these variables before the effective "
                "topology can be resolved:\n  "
                + "\n  ".join(REQUIRED_INTERPOLATION_VARS)
                + "\n\nSupply them with --env-file; each *_SECRET_FILE must point "
                  "at an existing file.\n\nDocker reported: " + detail
            )
        raise TopologyError(f"docker compose config failed: {detail}")
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise TopologyError(
            f"docker compose config emitted invalid JSON: {exc}"
        ) from exc


# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------


def _check_service_set(topology: Mapping[str, Any]) -> list[str]:
    configured = set(topology.get("services") or {})
    expected = set(EXPECTED)
    findings = []
    for name in sorted(expected - configured):
        findings.append(f"service {name} is missing from the effective topology")
    for name in sorted(configured - expected):
        findings.append(f"service {name} is not part of the declared deployment")
    return findings


def _check_roles(name: str, service: Mapping[str, Any], spec: ServiceSpec) -> list[str]:
    role = (service.get("environment") or {}).get("VOSCUS_SERVICE_ROLE")
    if role != spec.role:
        return [f"{name}: VOSCUS_SERVICE_ROLE is {role!r}, expected {spec.role!r}"]
    return []


def _check_enforcement(
    name: str, service: Mapping[str, Any], spec: ServiceSpec,
) -> list[str]:
    """Phase 1 enforcement is declared on exactly the services that apply it.

    Deliberately independent of ``_check_roles``: a correct VOSCUS_SERVICE_ROLE
    must never stand in for a missing gate. A service can carry the right role
    and still start with enforcement off, which is precisely the hole this
    closes.

    ``forbidden`` rejects ANY presence, including "false". The router runs nginx,
    the sandbox ships only the SDK, and the reconciler runs outside create_app --
    so the variable would be inert on all three, and an inert flag advertises a
    gate that is never applied.
    """
    environment = service.get("environment") or {}
    present = ENFORCEMENT_VAR in environment
    raw = environment.get(ENFORCEMENT_VAR)

    if spec.enforcement == "forbidden":
        if present:
            return [
                f"{name}: {ENFORCEMENT_VAR} is set to {raw!r}, but this service "
                "never applies it"
            ]
        return []

    if not present:
        return [f"{name}: {ENFORCEMENT_VAR} is not set"]
    # Coerced, so a YAML bool or a number cannot pass on a type mismatch.
    if str(raw).strip().lower() not in ENFORCEMENT_TRUE:
        return [
            f"{name}: {ENFORCEMENT_VAR} is {raw!r}, expected one of "
            f"{sorted(ENFORCEMENT_TRUE)}"
        ]
    return []


def _check_networks(name: str, service: Mapping[str, Any], spec: ServiceSpec) -> list[str]:
    attached = frozenset(service.get("networks") or {})
    if attached != spec.networks:
        return [
            f"{name}: attached to {sorted(attached)}, expected {sorted(spec.networks)}"
        ]
    return []


def _check_secrets(name: str, service: Mapping[str, Any], spec: ServiceSpec) -> list[str]:
    held = frozenset(entry["source"] for entry in (service.get("secrets") or []))
    if held != spec.secrets:
        return [f"{name}: holds secrets {sorted(held)}, expected {sorted(spec.secrets)}"]
    return []


def _check_mounts(name: str, service: Mapping[str, Any], spec: ServiceSpec) -> list[str]:
    findings: list[str] = []
    mounts = service.get("volumes") or []
    by_target = {entry["target"]: entry for entry in mounts}
    if len(by_target) != len(mounts):
        findings.append(f"{name}: two mounts share one container path")
    for target in sorted(set(by_target) - set(spec.mounts)):
        findings.append(f"{name}: unexpected mount at {target}")
    for target in sorted(set(spec.mounts) - set(by_target)):
        findings.append(f"{name}: required mount {target} is missing")
    for target, read_only in sorted(spec.mounts.items()):
        entry = by_target.get(target)
        if entry is None:
            continue
        if bool(entry.get("read_only", False)) != read_only:
            findings.append(
                f"{name}: {target} is "
                f"{'read-only' if entry.get('read_only') else 'writable'}, expected "
                f"{'read-only' if read_only else 'writable'}"
            )
        expected_source = spec.mount_sources.get(target)
        actual_source = _basename(str(entry.get("source", "")))
        if expected_source and actual_source != expected_source:
            findings.append(
                f"{name}: {target} is backed by {actual_source!r}, "
                f"expected {expected_source!r}"
            )
    return findings


def _check_published_ports(
    name: str, service: Mapping[str, Any], spec: ServiceSpec,
) -> list[str]:
    published = tuple(
        (entry.get("host_ip"), int(entry.get("target")))
        for entry in (service.get("ports") or [])
    )
    if published != spec.published:
        return [
            f"{name}: publishes {list(published)}, expected {list(spec.published)}"
        ]
    return []


def _check_hardening(name: str, service: Mapping[str, Any]) -> list[str]:
    findings: list[str] = []
    if service.get("read_only") is not True:
        findings.append(f"{name}: root filesystem is not read_only")
    if service.get("cap_drop") != ["ALL"]:
        findings.append(f"{name}: does not cap_drop ALL")
    if "no-new-privileges:true" not in (service.get("security_opt") or []):
        findings.append(f"{name}: does not set no-new-privileges")
    if service.get("privileged"):
        findings.append(f"{name}: runs privileged")
    for setting in ("pid", "ipc", "network_mode", "userns_mode", "cgroup_parent"):
        if service.get(setting):
            findings.append(f"{name}: sets host-level {setting}={service[setting]!r}")
    return findings


def _check_no_docker_socket(name: str, service: Mapping[str, Any]) -> list[str]:
    """A mounted Docker socket is root on the host, and ends every guarantee."""
    findings = []
    for entry in service.get("volumes") or []:
        source = str(entry.get("source", ""))
        if "docker.sock" in source or "docker.sock" in str(entry.get("target", "")):
            findings.append(f"{name}: mounts the Docker socket")
    for value in (service.get("environment") or {}).values():
        if "docker.sock" in str(value):
            findings.append(f"{name}: references the Docker socket in its environment")
    return findings


def _check_agent_authority(topology: Mapping[str, Any]) -> list[str]:
    """The negative-authority claim, checked against the merged topology.

    Stated separately from the agent's ``ServiceSpec`` because these are the
    properties the enforcement contract asserts by name. An exact spec would
    catch each of them too; saying them explicitly means a future relaxation of
    the spec cannot quietly retire the claim as well.
    """
    agent = (topology.get("services") or {}).get("voscus-agent-sandbox")
    if agent is None:
        return ["voscus-agent-sandbox is absent; agent authority cannot be validated"]

    findings: list[str] = []
    if agent.get("volumes"):
        findings.append("the agent has filesystem mounts; it must have none")
    held = {entry["source"] for entry in (agent.get("secrets") or [])}
    forbidden = held - {"agent_api_key"}
    if forbidden:
        findings.append(f"the agent holds credentials beyond its broker key: {sorted(forbidden)}")
    networks = set(agent.get("networks") or {})
    if networks != {"agent_control"}:
        findings.append(
            f"the agent is attached to {sorted(networks)}; only agent_control is permitted"
        )
    environment = agent.get("environment") or {}
    for name, value in sorted(environment.items()):
        if "TOKEN" in name or "SECRET" in name.replace("_SECRET_FILE", ""):
            findings.append(f"the agent receives a credential through {name}")
        if "GITHUB_TOKEN" in str(value):
            findings.append(f"the agent environment leaks a provider token in {name}")
    return findings


def _check_networks_are_internal(topology: Mapping[str, Any]) -> list[str]:
    findings = []
    networks = topology.get("networks") or {}
    for name in sorted(INTERNAL_NETWORKS):
        declared = networks.get(name)
        if declared is None:
            findings.append(f"network {name} is missing")
        elif declared.get("internal") is not True:
            findings.append(f"network {name} is not internal")
    if "provider_egress" not in networks:
        findings.append("network provider_egress is missing")
    return findings


def validate(topology: Mapping[str, Any]) -> list[str]:
    """Return every violation found. An empty list means conforming."""
    findings = _check_service_set(topology)
    findings += _check_networks_are_internal(topology)
    findings += _check_agent_authority(topology)

    services = topology.get("services") or {}
    for name in sorted(set(EXPECTED) & set(services)):
        service, spec = services[name], EXPECTED[name]
        findings += _check_roles(name, service, spec)
        findings += _check_enforcement(name, service, spec)
        findings += _check_networks(name, service, spec)
        findings += _check_secrets(name, service, spec)
        findings += _check_mounts(name, service, spec)
        findings += _check_published_ports(name, service, spec)
        findings += _check_hardening(name, service)
        findings += _check_no_docker_socket(name, service)
    return findings


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--env-file",
        help="env file supplying the required *_SECRET_FILE paths and the "
             "repository allowlist (see --help output for the full list)",
    )
    parser.add_argument(
        "--json", action="store_true", help="emit findings as JSON",
    )
    args = parser.parse_args(argv)

    try:
        check_compose_supports_json()
        topology = load_topology(env_file=args.env_file)
    except TopologyError as exc:
        print(f"cannot validate: {exc}", file=sys.stderr)
        return EXIT_UNUSABLE

    findings = validate(topology)
    if args.json:
        print(json.dumps({"conforming": not findings, "findings": findings}, indent=2))
    elif findings:
        print("Phase 1 containment violations:")
        for finding in findings:
            print(f"  - {finding}")
    else:
        print("effective topology conforms to the Phase 1 containment contract")
    return EXIT_VIOLATIONS if findings else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
