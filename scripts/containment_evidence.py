#!/usr/bin/env python3
# pylint: disable=too-many-lines
"""Produce, sanitize and verify the Phase 1 containment evidence set.

Evidence is only worth what it can be checked against, so this module draws one
distinction throughout: whether **this repository owns the shape** of a document.

*Owned* documents — probes, the runtime attestation, image identity, the topology
verdict, the toolchain record and the run binding — have exact schemas, and an
unknown field is rejected outright. That is affordable because we define them.

*Foreign* documents — Docker's merged Compose output — do not. Enumerating every
field Compose might emit would be brittle across Docker versions without making
anything safer, so the effective topology is checked for the **security
semantics** that actually matter instead, and the shared secret scanner still
runs over it.

Two independent defences keep secrets out. The attestation is *constructed* field
by field from ``docker inspect`` rather than filtered, so a new Docker field
cannot appear by default; and ``scan_for_secrets`` then walks every finished
document for forbidden names. Matching is by **exact name**, never by substring —
rejecting anything containing "key" would fire on ``NetworkID`` and on
``VOSCUS_WORKFLOW_KEY_PREFIX``, which is a harmless idempotency prefix.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess  # nosec B404 - fixed argv, never a shell
import sys
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Mapping, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

import validate_phase1_containment as topology_validator  # noqa: E402  pylint: disable=wrong-import-position

EVIDENCE_DIRNAME = ".docker-evidence/containment"

REDACTION_VERSION = "1"
VALIDATOR_CONTRACT_VERSION = "1"
SUPPORTED_REDACTION_VERSIONS = frozenset({"1"})
SUPPORTED_VALIDATOR_VERSIONS = frozenset({"1"})

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")

# The four backends the live proof brings up and attests.
ATTESTED_SERVICES: frozenset[str] = frozenset({
    "voscus", "voscus-provider-gateway", "voscus-git-transport", "voscus-router",
})

PROBE_PHASES: tuple[str, ...] = ("initial", "approved")

# Every file the complete set must contain.
REQUIRED_EVIDENCE: tuple[str, ...] = (
    "probe-initial.json",
    "probe-approved.json",
    "runtime-attestation.json",
    "image-identity.json",
    "effective-topology.json",
    "topology-validation.json",
    "toolchain.json",
    "binding.json",
)


# ---------------------------------------------------------------------------
# The credential registry
# ---------------------------------------------------------------------------

# Every credential-bearing environment variable, mapped to the file-backed form
# that is permitted to carry it. Built from the repository, not from memory: a
# hand-recalled list is exactly the wrong shape here, and an earlier draft of
# this work missed four of them.
#
# ``None`` means the variable has no file counterpart anywhere in the tree.
CREDENTIAL_ENV: Mapping[str, str | None] = {
    "VOSCUS_ADMIN_KEY": "VOSCUS_ADMIN_KEY_FILE",
    "VOSCUS_AGENT_API_KEY": "VOSCUS_AGENT_API_KEY_FILE",
    "VOSCUS_AGENT_KEYS": "VOSCUS_AGENT_KEYS_FILE",
    # CLI / operator client only; no file form exists in the tree.
    "VOSCUS_OPERATOR_KEY": None,
    "VOSCUS_OPERATOR_API_KEY": "VOSCUS_OPERATOR_API_KEY_FILE",
    "VOSCUS_OPERATOR_KEYS": "VOSCUS_OPERATOR_KEYS_FILE",
    "VOSCUS_GITHUB_TOKEN": "VOSCUS_GITHUB_TOKEN_FILE",
    "VOSCUS_GITHUB_WEBHOOK_SECRET": "VOSCUS_GITHUB_WEBHOOK_SECRET_FILE",
    "VOSCUS_GIT_HTTPS_TOKEN": "VOSCUS_GIT_HTTPS_TOKEN_FILE",
    "VOSCUS_SHELL_HMAC_KEY": "VOSCUS_SHELL_HMAC_KEY_FILE",
    # Test-only fixture. Registered defensively: it must never reach a deployment.
    "VOSCUS_TEST_SECRET": "VOSCUS_TEST_SECRET_FILE",
}

# Both halves of the registry, which is what the git transport's own
# ``_SENSITIVE_ENV`` declaration is compared against.
REGISTERED_SENSITIVE_ENV: frozenset[str] = frozenset(CREDENTIAL_ENV) | frozenset(
    value for value in CREDENTIAL_ENV.values() if value is not None
)

# Which file-backed credentials each service is permitted to hold, and the exact
# container path each must carry. Anything else is an unexpected credential.
EXPECTED_SECRET_FILES: Mapping[str, Mapping[str, str]] = {
    "voscus": {
        "VOSCUS_AGENT_KEYS_FILE": "/run/secrets/agent_keys",
        "VOSCUS_OPERATOR_KEYS_FILE": "/run/secrets/operator_keys",
        "VOSCUS_SHELL_HMAC_KEY_FILE": "/run/secrets/shell_hmac_key",
    },
    "voscus-provider-gateway": {
        "VOSCUS_AGENT_KEYS_FILE": "/run/secrets/agent_keys",
        "VOSCUS_OPERATOR_KEYS_FILE": "/run/secrets/operator_keys",
        "VOSCUS_GITHUB_TOKEN_FILE": "/run/secrets/github_token",
    },
    "voscus-git-transport": {
        "VOSCUS_AGENT_KEYS_FILE": "/run/secrets/agent_keys",
        "VOSCUS_GIT_HTTPS_TOKEN_FILE": "/run/secrets/git_https_token",
    },
    "voscus-reconciler": {
        "VOSCUS_GITHUB_TOKEN_FILE": "/run/secrets/github_token",
    },
    "voscus-agent-sandbox": {
        "VOSCUS_AGENT_API_KEY_FILE": "/run/secrets/agent_api_key",
    },
    "voscus-router": {},
}

# Absolute paths that belong to the container and are the point of the evidence.
# Anything absolute outside these is a host path and must not survive redaction.
CONTAINER_PATH_PREFIXES: tuple[str, ...] = (
    "/run/secrets/", "/workspace", "/app/", "/etc/nginx/", "/tmp",
)


# ---------------------------------------------------------------------------
# The shared secret scanner
# ---------------------------------------------------------------------------

# Exact names and dotted paths, never substrings.
FORBIDDEN_FIELDS: frozenset[str] = frozenset({
    "Env", "Config", "Config.Env", "Cmd", "Entrypoint",
    "Authorization", "authorization", "headers", "credentials",
    "token", "secret", "password", "Secrets",
})


class EvidenceError(RuntimeError):
    """Evidence is missing, malformed, or carries something it must not."""


def scan_for_secrets(document: Any, *, path: str = "") -> None:
    """Reject any forbidden field name at any depth, in mappings or sequences.

    Runs over every artifact regardless of schema, owned or foreign, so a leak
    has to defeat both this and the per-document validator.
    """
    if isinstance(document, Mapping):
        for key, value in document.items():
            here = f"{path}.{key}" if path else str(key)
            if str(key) in FORBIDDEN_FIELDS or here in FORBIDDEN_FIELDS:
                raise EvidenceError(f"forbidden field {here!r} in evidence")
            scan_for_secrets(value, path=here)
    elif isinstance(document, (list, tuple)):
        for index, item in enumerate(document):
            scan_for_secrets(item, path=f"{path}[{index}]")


def _reject_unknown(document: Mapping[str, Any], allowed: Iterable[str], label: str) -> None:
    unknown = sorted(set(document) - set(allowed))
    if unknown:
        raise EvidenceError(f"{label} carries unknown field(s) {unknown}")


def _require(document: Mapping[str, Any], required: Iterable[str], label: str) -> None:
    missing = sorted(set(required) - set(document))
    if missing:
        raise EvidenceError(f"{label} is missing field(s) {missing}")


def _digest(value: object, label: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise EvidenceError(f"{label} is not a canonical lowercase SHA-256")
    return value


def _required_printable_string(value: object, label: str) -> str:
    """Require a non-empty, printable string for an owned evidence field."""
    if not isinstance(value, str) or not value.strip():
        raise EvidenceError(f"{label} must be a non-empty string")
    if not value.isprintable():
        raise EvidenceError(f"{label} contains control characters or newlines")
    return value


def _require_image_id(value: object, label: str) -> str:
    """Require Docker's canonical immutable image identifier."""
    if not isinstance(value, str) or _IMAGE_ID.fullmatch(value) is None:
        raise EvidenceError(
            f"{label} is not sha256 followed by exactly 64 lowercase hex characters"
        )
    return value


# ---------------------------------------------------------------------------
# Owned document schemas
# ---------------------------------------------------------------------------

PROBE_FIELDS = frozenset({
    "phase", "brokered_create", "create_decision", "create_operation_id", "path",
    "brokered_overwrite", "overwrite_decision", "overwrite_operation_id",
    "approval_id",
})

ATTESTATION_ENTRY_FIELDS = frozenset({
    "service", "image", "image_id", "read_only_root", "privileged",
    "cap_add", "cap_drop", "security_opt", "pid_mode", "ipc_mode",
    "network_mode", "networks", "published_ports", "mounts",
})

MOUNT_FIELDS = frozenset({"destination", "type", "rw", "logical_source"})
PORT_FIELDS = frozenset({"host_ip", "host_port", "container_port"})

SECRET_MOUNT_PREFIX = "/run/secrets/"

# `EXPECTED` declares each mount's destination, access mode and logical source,
# but not its Docker type. Declared once here and pinned by the drift test rather
# than added to ServiceSpec, which would change the topology validator's contract.
MOUNT_TYPES: Mapping[str, str] = {
    "/app/data": "volume",
    "/workspace": "volume",
    "/workspace/.git": "volume",
    "/app/policies": "bind",
    "/etc/nginx/nginx.conf": "bind",
}

# Bind sources whose basename is stable across deployments and therefore worth
# asserting. Secret binds are identified by destination instead (their host
# filename is deployment-specific); no other ordinary bind exists.
STABLE_BIND_SOURCES = frozenset({"/app/policies", "/etc/nginx/nginx.conf"})

SUPPORTED_MOUNT_TYPES = frozenset({"volume", "bind"})


def runtime_contract(service: str) -> dict[str, Any]:
    """What one running container must look like, derived from `EXPECTED`.

    Derived rather than restated so the deployment is declared exactly once. The
    hand-written drift test in ``tests/test_containment_evidence.py`` pins the
    result, so changing ``EXPECTED`` still costs a human edit here.
    """
    spec = topology_validator.EXPECTED[service]
    mounts: dict[str, dict[str, Any]] = {}
    for destination, read_only in spec.mounts.items():
        mounts[destination] = {
            "type": MOUNT_TYPES[destination],
            "rw": not read_only,
            "logical_source": spec.mount_sources.get(destination),
        }
    for secret in spec.secrets:
        # Read-only, always: a writable credential mount is a credential the
        # container can rewrite.
        mounts[f"{SECRET_MOUNT_PREFIX}{secret}"] = {
            "type": "bind", "rw": False, "logical_source": secret,
        }
    return {
        "networks": frozenset(spec.networks),
        "mounts": mounts,
        "published": tuple(spec.published),
    }


def validate_probe(document: Mapping[str, Any]) -> Mapping[str, Any]:
    """One phase of the brokered-mutation probe."""
    _reject_unknown(document, PROBE_FIELDS, "probe evidence")
    _require(document, (
        "phase", "brokered_create", "create_decision", "create_operation_id",
        "path", "brokered_overwrite", "approval_id",
    ), "probe evidence")
    if document["phase"] not in PROBE_PHASES:
        raise EvidenceError(f"probe phase {document['phase']!r} is not recognised")
    if not str(document["approval_id"]).strip():
        raise EvidenceError("probe evidence carries an empty approval_id")
    return document


def _validate_ports(name: str, entry: Mapping[str, Any], expected) -> None:
    """Published ports, exactly — and loopback only where any exist."""
    published = entry["published_ports"]
    for binding in published:
        _reject_unknown(binding, PORT_FIELDS, f"published port in {name}")
        _require(binding, PORT_FIELDS, f"published port in {name}")
        port = binding["host_port"]
        if not isinstance(port, int) or isinstance(port, bool):
            raise EvidenceError(f"{name}: host_port {port!r} is not an integer")
        if not 1 <= port <= 65535:
            raise EvidenceError(f"{name}: host_port {port} is out of range")
        if binding["host_ip"] != "127.0.0.1":
            raise EvidenceError(
                f"{name}: publishes on {binding['host_ip']!r}, not loopback"
            )
    actual = sorted(
        (binding["host_ip"], str(binding["container_port"]).split("/", 1)[0])
        for binding in published
    )
    wanted = sorted((host_ip, str(port)) for host_ip, port in expected)
    if actual != wanted:
        raise EvidenceError(f"{name}: publishes {actual}, expected {wanted}")


def _validate_mounts(  # pylint: disable=too-many-branches
    name: str, entry: Mapping[str, Any], expected,
) -> None:
    """Destination, type, logical source AND access mode — all four.

    Destination and mode alone are not identity: a different volume or host bind
    landing at the expected path with the expected mode would pass while granting
    authority nobody declared.
    """
    mounts = entry["mounts"]
    if not isinstance(mounts, list):
        raise EvidenceError(f"{name}: mounts must be an array")
    for index, mount in enumerate(mounts):
        if not isinstance(mount, Mapping):
            raise EvidenceError(f"{name}: mount {index} must be an object")
        label = f"mount {index} in {name}"
        _reject_unknown(mount, MOUNT_FIELDS, label)
        _require(mount, MOUNT_FIELDS, label)
        _required_printable_string(mount["destination"], f"{label}.destination")
        _required_printable_string(mount["type"], f"{label}.type")
        _required_printable_string(
            mount["logical_source"], f"{label}.logical_source"
        )
        if not isinstance(mount["rw"], bool):
            raise EvidenceError(f"{label}.rw must be a boolean")
    destinations = [mount["destination"] for mount in mounts]
    duplicates = sorted({d for d in destinations if destinations.count(d) > 1})
    if duplicates:
        raise EvidenceError(f"{name}: duplicate mount destination(s) {duplicates}")

    by_destination = {mount["destination"]: mount for mount in mounts}
    unexpected = sorted(set(by_destination) - set(expected))
    if unexpected:
        raise EvidenceError(f"{name}: unexpected mount(s) {unexpected}")
    missing = sorted(set(expected) - set(by_destination))
    if missing:
        raise EvidenceError(f"{name}: missing mount(s) {missing}")

    for destination, wanted in sorted(expected.items()):
        mount = by_destination[destination]
        if mount["type"] not in SUPPORTED_MOUNT_TYPES:
            raise EvidenceError(
                f"{name}: {destination} has unsupported type {mount['type']!r}"
            )
        if mount["type"] != wanted["type"]:
            raise EvidenceError(
                f"{name}: {destination} is a {mount['type']}, expected {wanted['type']}"
            )
        if bool(mount["rw"]) != wanted["rw"]:
            raise EvidenceError(
                f"{name}: {destination} is "
                f"{'writable' if mount['rw'] else 'read-only'}, expected "
                f"{'writable' if wanted['rw'] else 'read-only'}"
            )
        # Logical identity is asserted for named volumes and for secrets. For
        # ordinary binds it is asserted only where the basename is stable across
        # deployments; a host filename must never become the authority.
        checkable = (
            wanted["type"] == "volume"
            or destination.startswith(SECRET_MOUNT_PREFIX)
            or destination in STABLE_BIND_SOURCES
        )
        if checkable and mount["logical_source"] != wanted["logical_source"]:
            raise EvidenceError(
                f"{name}: {destination} is backed by {mount['logical_source']!r}, "
                f"expected {wanted['logical_source']!r}"
            )
        if "docker.sock" in str(mount["logical_source"]) or "docker.sock" in destination:
            raise EvidenceError(f"{name}: mounts the Docker socket")


def _validate_hardening(name: str, entry: Mapping[str, Any]) -> None:
    """Universal container hardening, enforced rather than recorded."""
    if entry["read_only_root"] is not True:
        raise EvidenceError(f"{name}: root filesystem is not read-only at runtime")
    if entry["privileged"] is not False:
        raise EvidenceError(f"{name}: runs privileged")
    if entry["cap_add"]:
        raise EvidenceError(f"{name}: adds capabilities {entry['cap_add']}")
    if [capability.upper() for capability in entry["cap_drop"]] != ["ALL"]:
        raise EvidenceError(
            f"{name}: cap_drop is {entry['cap_drop']}, expected exactly ALL"
        )
    if not any("no-new-privileges" in str(option) for option in entry["security_opt"]):
        raise EvidenceError(f"{name}: does not set no-new-privileges")
    if entry["pid_mode"] not in ("", "private"):
        raise EvidenceError(f"{name}: shares PID namespace ({entry['pid_mode']!r})")
    if entry["ipc_mode"] == "host":
        raise EvidenceError(f"{name}: shares the host IPC namespace")
    if entry["network_mode"] == "host":
        raise EvidenceError(f"{name}: uses host networking")


def validate_runtime_attestation(document: Mapping[str, Any]) -> Mapping[str, Any]:
    """Enforce the running security values, not merely the document shape.

    Everything asserted here derives from ``EXPECTED`` -- the same single
    declaration the topology validator uses -- so the deployment is described
    once and this artifact cannot quietly disagree with the configuration it is
    supposed to attest.
    """
    _reject_unknown(document, {"project", "services"}, "runtime attestation")
    _require(document, {"project", "services"}, "runtime attestation")
    project = document["project"]
    if not isinstance(project, str) or not project.strip():
        raise EvidenceError("runtime attestation records no Compose project")

    services = document["services"]
    if not isinstance(services, Mapping):
        raise EvidenceError("runtime attestation services must be an object")
    if set(services) != set(ATTESTED_SERVICES):
        raise EvidenceError(
            f"runtime attestation covers {sorted(services)}, expected "
            f"{sorted(ATTESTED_SERVICES)}"
        )

    for name, entry in sorted(services.items()):
        _reject_unknown(entry, ATTESTATION_ENTRY_FIELDS, f"attestation for {name}")
        _require(entry, ATTESTATION_ENTRY_FIELDS, f"attestation for {name}")
        if entry["service"] != name:
            raise EvidenceError(
                f"attestation for {name} names service {entry['service']!r}"
            )
        _required_printable_string(entry["image"], f"attestation image for {name}")
        _require_image_id(entry["image_id"], f"attestation image_id for {name}")

        contract = runtime_contract(name)
        _validate_hardening(name, entry)
        if frozenset(entry["networks"]) != contract["networks"]:
            raise EvidenceError(
                f"{name}: attached to {sorted(entry['networks'])}, expected "
                f"{sorted(contract['networks'])}"
            )
        _validate_mounts(name, entry, contract["mounts"])
        _validate_ports(name, entry, contract["published"])

    # Falls out of the per-service mount contract, but stated explicitly because
    # it is the structural fact the enforcement contract cites by name.
    writers = sorted(
        name for name, entry in services.items()
        if any(
            mount["destination"] == "/workspace/.git" and mount["rw"]
            for mount in entry["mounts"]
        )
    )
    if writers != ["voscus-git-transport"]:
        raise EvidenceError(
            f"Git metadata is writable by {writers}, expected only "
            "['voscus-git-transport']"
        )
    return document


def validate_image_identity(document: Mapping[str, Any]) -> Mapping[str, Any]:
    """Service → image name and immutable image ID."""
    _reject_unknown(document, {"services"}, "image identity")
    _require(document, {"services"}, "image identity")
    services = document["services"]
    if set(services) != set(ATTESTED_SERVICES):
        raise EvidenceError(
            f"image identity covers {sorted(services)}, expected "
            f"{sorted(ATTESTED_SERVICES)}"
        )
    for name, entry in services.items():
        _reject_unknown(entry, {"image", "image_id"}, f"image identity for {name}")
        _require(entry, {"image", "image_id"}, f"image identity for {name}")
        _required_printable_string(entry["image"], f"image identity name for {name}")
        _require_image_id(entry["image_id"], f"image identity image_id for {name}")
    return document


TOPOLOGY_VALIDATION_FIELDS = frozenset({
    "conforming", "findings", "validated_source_sha256",
    "retained_redacted_sha256", "redaction_version", "validator_contract_version",
})


def validate_topology_validation(document: Mapping[str, Any]) -> Mapping[str, Any]:
    """The verdict, plus the two digests and the versions that produced them."""
    _reject_unknown(document, TOPOLOGY_VALIDATION_FIELDS, "topology validation")
    _require(document, TOPOLOGY_VALIDATION_FIELDS, "topology validation")
    if document["conforming"] is not True:
        raise EvidenceError("topology validation does not report a conforming topology")
    if document["findings"] != []:
        raise EvidenceError(
            f"topology validation carries findings: {document['findings']}"
        )
    _digest(document["validated_source_sha256"], "validated_source_sha256")
    _digest(document["retained_redacted_sha256"], "retained_redacted_sha256")
    if document["redaction_version"] not in SUPPORTED_REDACTION_VERSIONS:
        raise EvidenceError(
            f"unsupported redaction_version {document['redaction_version']!r}"
        )
    if document["validator_contract_version"] not in SUPPORTED_VALIDATOR_VERSIONS:
        raise EvidenceError(
            "unsupported validator_contract_version "
            f"{document['validator_contract_version']!r}"
        )
    return document


MAX_VERSION_LENGTH = 64


def _require_version(value: object, label: str) -> None:
    """A version must be a real, printable, bounded string.

    An empty version is an absent fact wearing the shape of a present one: the
    document validates, the toolchain is recorded, and nobody can say what
    produced the evidence.
    """
    if not isinstance(value, str):
        raise EvidenceError(f"{label} must be a string, got {type(value).__name__}")
    if not value.strip():
        raise EvidenceError(f"{label} is empty")
    if len(value) > MAX_VERSION_LENGTH:
        raise EvidenceError(
            f"{label} exceeds {MAX_VERSION_LENGTH} characters"
        )
    if not value.isprintable():
        raise EvidenceError(f"{label} contains control characters or newlines")


def validate_toolchain(document: Mapping[str, Any]) -> Mapping[str, Any]:
    """Normalised Docker/Compose versions — one object, not two concatenated."""
    _reject_unknown(document, {"docker", "compose"}, "toolchain")
    _require(document, {"docker", "compose"}, "toolchain")
    _reject_unknown(document["docker"], {"client_version", "server_version"}, "toolchain.docker")
    _require(document["docker"], {"client_version", "server_version"}, "toolchain.docker")
    _reject_unknown(document["compose"], {"version"}, "toolchain.compose")
    _require(document["compose"], {"version"}, "toolchain.compose")
    _require_version(document["docker"]["client_version"], "toolchain.docker.client_version")
    _require_version(document["docker"]["server_version"], "toolchain.docker.server_version")
    _require_version(document["compose"]["version"], "toolchain.compose.version")
    return document


def validate_binding(document: Mapping[str, Any]) -> Mapping[str, Any]:
    """Which commit, run and attempt produced this evidence."""
    fields = {"commit", "run_id", "run_attempt"}
    _reject_unknown(document, fields, "evidence binding")
    _require(document, fields, "evidence binding")
    for field in sorted(fields):
        if not str(document[field]).strip():
            raise EvidenceError(f"evidence binding has an empty {field}")
    return document


# ---------------------------------------------------------------------------
# The foreign document: Docker's merged Compose output
# ---------------------------------------------------------------------------


def _is_host_path(value: str) -> bool:
    """Absolute, but not one of the container paths the evidence is about."""
    text = str(value)
    if re.match(r"^[A-Za-z]:[\\/]", text) or text.startswith("\\\\"):
        return True  # Windows drive or UNC
    if not text.startswith("/"):
        return False
    return not text.startswith(CONTAINER_PATH_PREFIXES)


def validate_effective_topology(document: Mapping[str, Any]) -> Mapping[str, Any]:
    """Security semantics of a schema this repository does not own.

    Deliberately not an exhaustive field allowlist: Compose's output grows across
    Docker versions, and enumerating it would break on upgrade without making
    anything safer. What is checked is what the evidence exists to establish.
    """
    if not isinstance(document.get("services"), Mapping):
        raise EvidenceError("effective topology has no services object")

    for name, service in sorted(document["services"].items()):
        environment = service.get("environment") or {}
        expected_files = EXPECTED_SECRET_FILES.get(name, {})

        for variable, value in sorted(environment.items()):
            # 1. Direct credentials must be absent or empty, everywhere.
            if variable in CREDENTIAL_ENV and str(value or "").strip():
                raise EvidenceError(
                    f"{name}: direct credential {variable} carries a value"
                )
            # 2/3. Only expected file references, each at its exact path.
            if variable in REGISTERED_SENSITIVE_ENV and variable.endswith("_FILE"):
                if variable not in expected_files:
                    raise EvidenceError(
                        f"{name}: unexpected credential file variable {variable}"
                    )
                if value != expected_files[variable]:
                    raise EvidenceError(
                        f"{name}: {variable} is {value!r}, expected "
                        f"{expected_files[variable]!r}"
                    )
            # 4. No file reference may point at the host.
            if variable.endswith("_FILE") and value and _is_host_path(str(value)):
                raise EvidenceError(f"{name}: {variable} points at a host path")

        missing = sorted(set(expected_files) - set(environment))
        if missing:
            raise EvidenceError(f"{name}: missing credential file variable(s) {missing}")

    _assert_no_host_paths(document)

    # The canonical Phase 1 contract, re-applied to the ARTIFACT.
    #
    # topology-validation.json saying `conforming: true` is a claim made by the
    # proof, not evidence: a retained topology could be rewritten to disable
    # enforcement, add a network, or move a credential, and every digest could be
    # recomputed to agree. Re-running the same validator that gated startup is
    # what makes the claim checkable, and it is why enforcement placement, roles,
    # networks, mounts, secrets, ports and hardening are all enforced here rather
    # than merely described.
    findings = topology_validator.validate(document)
    if findings:
        raise EvidenceError(
            "the retained topology does not satisfy the Phase 1 containment "
            f"contract: {'; '.join(sorted(findings))}"
        )
    return document


def _host_path_locations(document: Mapping[str, Any]) -> list[tuple[str, str]]:
    """Every Compose location known to carry a host path, with its value."""
    found: list[tuple[str, str]] = []
    for name, secret in (document.get("secrets") or {}).items():
        if isinstance(secret, Mapping) and "file" in secret:
            found.append((f"secrets.{name}.file", str(secret["file"])))
    for name, service in (document.get("services") or {}).items():
        for index, mount in enumerate(service.get("volumes") or []):
            if isinstance(mount, Mapping) and mount.get("type") == "bind":
                found.append(
                    (f"services.{name}.volumes[{index}].source",
                     str(mount.get("source", "")))
                )
        build = service.get("build")
        if isinstance(build, Mapping) and "context" in build:
            found.append((f"services.{name}.build.context", str(build["context"])))
    return found


def _assert_no_host_paths(document: Mapping[str, Any]) -> None:
    leaked = [
        f"{location}={value!r}"
        for location, value in _host_path_locations(document)
        if _is_host_path(value)
    ]
    if leaked:
        raise EvidenceError(f"unredacted host path(s) in evidence: {leaked}")


def redact_topology(document: Mapping[str, Any]) -> dict[str, Any]:
    """Reduce host paths to basenames, field by field over Compose structure.

    Field-aware rather than a string sweep on purpose. A generic "replace
    anything absolute" rule would destroy ``/run/secrets/github_token`` and
    ``/workspace/.git`` — the very paths the proof exists to establish.
    """
    redacted = json.loads(json.dumps(document))

    for secret in (redacted.get("secrets") or {}).values():
        if isinstance(secret, Mapping) and "file" in secret:
            secret["file"] = PurePosixPath(
                str(secret["file"]).replace("\\", "/")
            ).name
    for service in (redacted.get("services") or {}).values():
        for mount in service.get("volumes") or []:
            if isinstance(mount, Mapping) and mount.get("type") == "bind":
                mount["source"] = PurePosixPath(
                    str(mount.get("source", "")).replace("\\", "/")
                ).name
        build = service.get("build")
        if isinstance(build, Mapping) and "context" in build:
            build["context"] = PurePosixPath(
                str(build["context"]).replace("\\", "/")
            ).name or "."
    return redacted


# ---------------------------------------------------------------------------
# Construction
# ---------------------------------------------------------------------------


def _logical_mount(project: str, mount: Mapping[str, Any]) -> dict[str, Any]:
    """Give a mount an identity that survives being written down.

    ``Source`` is useless for named volumes: every one resolves to
    ``/var/lib/docker/volumes/{Name}/_data``, so its basename is always the
    literal ``_data``. Docker records the real identity in ``Name``, which is
    project-prefixed, so the logical volume is the exact prefix stripped off.

    Secret binds are identified by their ``/run/secrets/<name>`` destination
    instead: their host filename is deployment-specific — a pytest temp path in
    the live proof — and must never become the authority for what they are.
    """
    kind = str(mount.get("Type", ""))
    destination = str(mount.get("Destination", ""))
    if kind not in SUPPORTED_MOUNT_TYPES:
        raise EvidenceError(f"unsupported mount type {kind!r} at {destination}")

    if kind == "volume":
        name = str(mount.get("Name") or "")
        if not name:
            raise EvidenceError(f"volume mounted at {destination} has no name")
        prefix = f"{project}_"
        if not name.startswith(prefix):
            raise EvidenceError(
                f"volume {name!r} at {destination} is not part of project {project!r}"
            )
        logical = name[len(prefix):]
    elif destination.startswith(SECRET_MOUNT_PREFIX):
        logical = destination[len(SECRET_MOUNT_PREFIX):]
    else:
        logical = PurePosixPath(
            str(mount.get("Source", "")).replace("\\", "/")
        ).name

    return {
        "destination": destination,
        "type": kind,
        "rw": bool(mount.get("RW")),
        "logical_source": logical,
    }


def _logical_networks(project: str, container: Mapping[str, Any]) -> list[str]:
    """Compose prefixes runtime networks; the contract speaks logical names.

    An exact-prefix strip, not a split: a project name containing an underscore
    would make a loose split silently produce the wrong network.
    """
    prefix = f"{project}_"
    logical = []
    for name in (container.get("NetworkSettings") or {}).get("Networks") or {}:
        if not str(name).startswith(prefix):
            raise EvidenceError(
                f"network {name!r} is not part of project {project!r}"
            )
        logical.append(str(name)[len(prefix):])
    return sorted(logical)


def _published_ports(container: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Structured, so loopback-only is checkable without parsing a string."""
    bindings = []
    host = container.get("HostConfig") or {}
    for container_port, entries in sorted((host.get("PortBindings") or {}).items()):
        for entry in entries or []:
            raw = str(entry.get("HostPort", ""))
            if not raw.isdigit():
                raise EvidenceError(f"published port {raw!r} is not numeric")
            bindings.append({
                "host_ip": str(entry.get("HostIp", "")),
                "host_port": int(raw),
                "container_port": str(container_port),
            })
    return bindings


def build_attestation(containers: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Construct the attestation field by field from raw `docker inspect`.

    Constructed, never filtered: a field Docker adds in a future release cannot
    appear here by default, which is the difference between an allowlist and a
    denylist that has to keep up.
    """
    services: dict[str, Any] = {}
    projects: set[str] = set()
    for container in containers:
        labels = (container.get("Config") or {}).get("Labels") or {}
        service = labels.get("com.docker.compose.service")
        if service is None:
            raise EvidenceError("a container carries no compose service label")
        project = labels.get("com.docker.compose.project")
        if not project:
            raise EvidenceError(f"{service} carries no compose project label")
        projects.add(str(project))
        host = container.get("HostConfig") or {}
        services[service] = {
            "service": service,
            "image": (container.get("Config") or {}).get("Image"),
            "image_id": container.get("Image"),
            "read_only_root": bool(host.get("ReadonlyRootfs")),
            "privileged": bool(host.get("Privileged")),
            "cap_add": sorted(host.get("CapAdd") or []),
            "cap_drop": sorted(host.get("CapDrop") or []),
            "security_opt": sorted(host.get("SecurityOpt") or []),
            "pid_mode": host.get("PidMode") or "",
            "ipc_mode": host.get("IpcMode") or "",
            "network_mode": host.get("NetworkMode") or "",
            "networks": _logical_networks(str(project), container),
            "published_ports": _published_ports(container),
            "mounts": sorted(
                (
                    _logical_mount(str(project), mount)
                    for mount in (container.get("Mounts") or [])
                ),
                key=lambda entry: str(entry["destination"]),
            ),
        }
    if len(projects) != 1:
        raise EvidenceError(
            f"containers report differing compose projects: {sorted(projects)}"
        )
    document = {"project": projects.pop(), "services": services}
    validate_runtime_attestation(document)
    scan_for_secrets(document)
    return document


def build_image_identity(attestation: Mapping[str, Any]) -> dict[str, Any]:
    """Derived from the attestation, so the two can never disagree at source."""
    document = {
        "services": {
            name: {"image": entry["image"], "image_id": entry["image_id"]}
            for name, entry in attestation["services"].items()
        }
    }
    validate_image_identity(document)
    return document


def build_probe_evidence(report: Mapping[str, Any], phase: str) -> dict[str, Any]:
    """Take the probe's own report and stamp the phase it came from."""
    document = {key: value for key, value in report.items() if key in PROBE_FIELDS}
    document["phase"] = phase
    validate_probe(document)
    scan_for_secrets(document)
    return document


def build_topology_validation(
    *, findings: Sequence[str], source_sha256: str, retained_sha256: str,
) -> dict[str, Any]:
    document = {
        "conforming": not findings,
        "findings": list(findings),
        "validated_source_sha256": source_sha256,
        "retained_redacted_sha256": retained_sha256,
        "redaction_version": REDACTION_VERSION,
        "validator_contract_version": VALIDATOR_CONTRACT_VERSION,
    }
    validate_topology_validation(document)
    return document


def serialize(document: Any) -> bytes:
    """Deterministic bytes, so a digest means the same thing on every run."""
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def write_evidence(path: Path, document: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(serialize(document))
    return path


# ---------------------------------------------------------------------------
# Toolchain and binding — owned documents, never assembled by shell
# ---------------------------------------------------------------------------


def _run(argv: Sequence[str]) -> str:
    result = subprocess.run(  # nosec B603 - fixed argv, never a shell
        list(argv), capture_output=True, text=True, check=False,
        stdin=subprocess.DEVNULL,
    )
    if result.returncode != 0:
        raise EvidenceError(f"{' '.join(argv)} failed: {result.stderr.strip()[:400]}")
    return result.stdout


def capture_toolchain() -> dict[str, Any]:
    """Normalise Docker's and Compose's version output into one owned document.

    Normalising rather than retaining the raw output is what lets
    ``validate_toolchain`` reject unknown fields without tracking Docker's
    evolving JSON schema. It also removes the shell-serialization path that
    produced two concatenated JSON documents in one file.
    """
    if shutil.which("docker") is None:
        raise EvidenceError("docker is not on PATH")
    docker = json.loads(_run(["docker", "version", "--format", "{{json .}}"]))
    compose = json.loads(_run(["docker", "compose", "version", "--format", "json"]))
    document = {
        "docker": {
            "client_version": str((docker.get("Client") or {}).get("Version", "")),
            "server_version": str(
                ((docker.get("Server") or {}).get("Components") or [{}])[0].get(
                    "Version", ""
                )
            ),
        },
        "compose": {"version": str(compose.get("version", ""))},
    }
    validate_toolchain(document)
    return document


def record_binding(*, commit: str, run_id: str, run_attempt: str) -> dict[str, Any]:
    document = {"commit": commit, "run_id": run_id, "run_attempt": run_attempt}
    validate_binding(document)
    return document


# ---------------------------------------------------------------------------
# Completeness
# ---------------------------------------------------------------------------

VALIDATORS = {
    "probe-initial.json": validate_probe,
    "probe-approved.json": validate_probe,
    "runtime-attestation.json": validate_runtime_attestation,
    "image-identity.json": validate_image_identity,
    "effective-topology.json": validate_effective_topology,
    "topology-validation.json": validate_topology_validation,
    "toolchain.json": validate_toolchain,
    "binding.json": validate_binding,
}


def reset_evidence_directory(root: Path) -> Path:
    """Recreate the containment evidence directory empty, and nothing else.

    Capture must start from nothing. The directory is gitignored, so a stale
    artifact from an earlier run survives indefinitely and would satisfy a
    completeness check that this run never actually satisfied.

    Only the containment directory is removed. Siblings -- notably
    ``.docker-evidence/control-plane-outage``, which PR3 owns -- are untouched,
    and the resolved target is required to sit beneath ``.docker-evidence`` so a
    caller cannot direct this at something else.
    """
    evidence_root = (root / ".docker-evidence").resolve()
    target = (root / EVIDENCE_DIRNAME).resolve()
    if target == evidence_root or evidence_root not in target.parents:
        raise EvidenceError(
            f"refusing to reset {target}: it is not inside {evidence_root}"
        )
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    return target


def verify_evidence_set(directory: Path) -> list[str]:
    """Every required file present, parseable, valid, and free of secrets."""
    problems: list[str] = []
    for name in REQUIRED_EVIDENCE:
        path = directory / name
        if not path.is_file():
            problems.append(f"{name} is missing")
            continue
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            problems.append(f"{name} is not readable JSON: {exc}")
            continue
        try:
            VALIDATORS[name](document)
            scan_for_secrets(document)
        except EvidenceError as exc:
            problems.append(f"{name}: {exc}")
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    verify = sub.add_parser("verify", help="fail unless the evidence set is complete")
    verify.add_argument("--directory", required=True)

    toolchain = sub.add_parser("capture-toolchain", help="write toolchain.json")
    toolchain.add_argument("--output", required=True)

    binding = sub.add_parser("record-binding", help="write binding.json")
    binding.add_argument("--commit", required=True)
    binding.add_argument("--run-id", required=True)
    binding.add_argument("--run-attempt", required=True)
    binding.add_argument("--output", required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "verify":
            problems = verify_evidence_set(Path(args.directory))
            if problems:
                print("containment evidence is incomplete:", file=sys.stderr)
                for problem in problems:
                    print(f"  - {problem}", file=sys.stderr)
                return 1
            print("containment evidence set is complete")
            return 0
        if args.command == "capture-toolchain":
            write_evidence(Path(args.output), capture_toolchain())
        else:
            write_evidence(Path(args.output), record_binding(
                commit=args.commit, run_id=args.run_id, run_attempt=args.run_attempt,
            ))
    except EvidenceError as exc:
        print(f"evidence generation failed: {exc}", file=sys.stderr)
        return 1
    return 0


__all__ = [
    "CREDENTIAL_ENV", "REGISTERED_SENSITIVE_ENV", "EXPECTED_SECRET_FILES",
    "ATTESTED_SERVICES", "PROBE_PHASES", "REQUIRED_EVIDENCE", "VALIDATORS",
    "EvidenceError", "scan_for_secrets", "redact_topology", "serialize",
    "write_evidence", "build_attestation", "build_image_identity",
    "build_probe_evidence", "build_topology_validation", "capture_toolchain",
    "record_binding", "verify_evidence_set", "topology_validator",
    "reset_evidence_directory", "runtime_contract", "MOUNT_TYPES",
    "REDACTION_VERSION", "VALIDATOR_CONTRACT_VERSION",
]

if __name__ == "__main__":
    raise SystemExit(main())
