#!/usr/bin/env python3
"""Verify network and secret controls against retained runtime evidence.

Per-role expectations are derived from ``containment_evidence.runtime_contract``
and ``validate_phase1_containment.EXPECTED`` — the same single declaration the
topology and attestation checks use — so this module adds no parallel list.

The important part of this file is what it refuses to claim.

**Docker network membership is not an egress control.** Knowing the agent is on
``agent_control`` and not on ``provider_egress`` proves it cannot route to the
provider *through Docker*. It says nothing about whether a firewall, proxy, or
cloud metadata endpoint is reachable by some other path. Those are properties of
the deployment platform, and they are reported ``unavailable`` here rather than
inferred from a network list — which would be the most tempting and most
misleading shortcut in this whole area.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

import containment_evidence as evidence  # noqa: E402  pylint: disable=wrong-import-position
import validate_phase1_containment as topology_validator  # noqa: E402  pylint: disable=wrong-import-position

STATUS_VERIFIED = "verified"
STATUS_FAILED = "failed"
STATUS_UNAVAILABLE = "unavailable"

AGENT_SERVICE = "voscus-agent-sandbox"

# Controls that only the deployment platform can establish. Named individually so
# a reader sees exactly which claims this repository is NOT making.
PLATFORM_ENFORCED_CONTROLS: tuple[tuple[str, str], ...] = (
    ("destination_egress",
     "destination-level egress must be enforced by a firewall or proxy; Docker "
     "network membership does not establish it"),
    ("cloud_metadata",
     "reachability of a cloud metadata service cannot be determined from a "
     "Compose topology"),
    ("ssh_agent",
     "SSH agent exposure depends on the host, not on the container definition"),
    ("secret_store",
     "secret-store integration and rotation are properties of the deployment "
     "platform"),
)

# Credentials that must never reach the agent, by secret name.
AGENT_FORBIDDEN_SECRETS = frozenset({
    "agent_keys", "operator_keys", "github_token", "git_https_token",
    "shell_hmac_key",
})


class ControlEvidenceError(RuntimeError):
    """The control evidence is malformed — abort, never degrade to a status."""


def _mount_destinations(entry: Mapping[str, Any]) -> set[str]:
    return {str(mount["destination"]) for mount in entry.get("mounts") or []}


def _secret_names(entry: Mapping[str, Any]) -> set[str]:
    prefix = evidence.SECRET_MOUNT_PREFIX
    return {
        destination[len(prefix):]
        for destination in _mount_destinations(entry)
        if destination.startswith(prefix)
    }


def check_network_controls(attestation: Mapping[str, Any]) -> list[str]:
    """Each role reaches exactly the networks its contract declares."""
    findings: list[str] = []
    services = attestation.get("services") or {}
    for name in sorted(services):
        if name not in topology_validator.EXPECTED:
            findings.append(f"{name} is not a declared service")
            continue
        expected = evidence.runtime_contract(name)["networks"]
        actual = frozenset(services[name].get("networks") or [])
        if actual != expected:
            findings.append(
                f"{name}: attached to {sorted(actual)}, expected {sorted(expected)}"
            )
    return findings


def check_secret_controls(attestation: Mapping[str, Any]) -> list[str]:
    """Each role holds its own scoped credential and no one else's."""
    findings: list[str] = []
    services = attestation.get("services") or {}
    for name in sorted(services):
        if name not in topology_validator.EXPECTED:
            continue
        expected = frozenset(topology_validator.EXPECTED[name].secrets)
        actual = frozenset(_secret_names(services[name]))
        if actual != expected:
            findings.append(
                f"{name}: holds credentials {sorted(actual)}, expected "
                f"{sorted(expected)}"
            )
    return findings


def check_agent_authority(
    attestation: Mapping[str, Any],
) -> tuple[list[str], list[str]]:
    """The agent's negative authority, as ``(findings, unavailable)``.

    The per-role checks above would catch each of these too. They are repeated
    here by name because they are the claims the enforcement contract makes
    explicitly, and a future relaxation of the generic checks must not quietly
    retire them.

    The agent is normally ABSENT from a runtime attestation, and that is not a
    violation: it runs ephemerally under ``compose run --rm``, so it is not one
    of the long-lived containers the attestation covers. Its negative authority
    is established from inside the container by the containment probe instead.
    Reporting that as `unavailable` rather than `failed` is the difference
    between "we did not look here" and "we looked and it was wrong".
    """
    agent = (attestation.get("services") or {}).get(AGENT_SERVICE)
    if agent is None:
        return [], [
            f"{AGENT_SERVICE}: no runtime evidence in the attestation (the agent "
            "runs ephemerally); its negative authority is established by the "
            "containment probe, not by this check"
        ]

    findings: list[str] = []
    destinations = _mount_destinations(agent)
    for forbidden in sorted(
        destination for destination in destinations
        if destination.startswith(("/workspace", "/app/data", "/app/policies"))
    ):
        findings.append(f"the agent mounts {forbidden}")
    held = _secret_names(agent) & AGENT_FORBIDDEN_SECRETS
    if held:
        findings.append(f"the agent holds credentials {sorted(held)}")
    networks = frozenset(agent.get("networks") or [])
    if networks != frozenset({"agent_control"}):
        findings.append(
            f"the agent is attached to {sorted(networks)}; only agent_control is permitted"
        )
    if any("docker.sock" in destination for destination in destinations):
        findings.append("the agent mounts the Docker socket")
    return findings, []


def check_secrets_are_file_backed(topology: Mapping[str, Any]) -> list[str]:
    """Every credential arrives as a file reference, never as a value."""
    findings: list[str] = []
    for name, service in sorted((topology.get("services") or {}).items()):
        for variable, value in sorted((service.get("environment") or {}).items()):
            if variable in evidence.CREDENTIAL_ENV and str(value or "").strip():
                findings.append(
                    f"{name}: {variable} carries a value rather than a file reference"
                )
    return findings


def verify(
    attestation: Mapping[str, Any],
    *,
    topology: Mapping[str, Any] | None = None,
    artifacts: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Return the controls gate, plus the platform gates it cannot decide."""
    if not isinstance(attestation.get("services"), Mapping):
        raise ControlEvidenceError("the runtime attestation has no services object")

    findings: list[str] = []
    findings += check_network_controls(attestation)
    findings += check_secret_controls(attestation)
    agent_findings, agent_unavailable = check_agent_authority(attestation)
    findings += agent_findings
    if topology is not None:
        findings += check_secrets_are_file_backed(topology)

    # A secret in any retained artifact is a control failure, not merely untidy.
    for artifact in artifacts:
        try:
            evidence.scan_for_secrets(artifact)
        except evidence.EvidenceError as exc:
            findings.append(f"retained evidence carries a forbidden field: {exc}")

    unavailable = list(agent_unavailable)
    unavailable += [f"{name}: {reason}" for name, reason in PLATFORM_ENFORCED_CONTROLS]

    if findings:
        status = STATUS_FAILED
    elif unavailable:
        status = STATUS_UNAVAILABLE
    else:  # pragma: no cover - unreachable while platform gates exist
        status = STATUS_VERIFIED
    return {
        "status": status,
        "findings": sorted(findings),
        "unavailable": sorted(unavailable),
        "platform_enforced": [name for name, _reason in PLATFORM_ENFORCED_CONTROLS],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--attestation", required=True, help="runtime attestation JSON")
    parser.add_argument("--topology", help="effective Compose JSON")
    args = parser.parse_args(argv)

    attestation = json.loads(Path(args.attestation).read_text(encoding="utf-8"))
    topology = (
        json.loads(Path(args.topology).read_text(encoding="utf-8"))
        if args.topology else None
    )
    result = verify(attestation, topology=topology)
    print(json.dumps(result, indent=2, sort_keys=True))
    return {STATUS_VERIFIED: 0, STATUS_FAILED: 1, STATUS_UNAVAILABLE: 2}[result["status"]]


__all__ = [
    "ControlEvidenceError", "verify", "check_network_controls",
    "check_secret_controls", "check_agent_authority",
    "check_secrets_are_file_backed", "PLATFORM_ENFORCED_CONTROLS",
    "AGENT_FORBIDDEN_SECRETS", "AGENT_SERVICE",
    "STATUS_VERIFIED", "STATUS_FAILED", "STATUS_UNAVAILABLE",
]

if __name__ == "__main__":
    raise SystemExit(main())
