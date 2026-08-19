#!/usr/bin/env python3
"""Verify a deployment would be admitted as a Phase 1 production deployment.

This deliberately does **not** restate the topology contract. Services, roles,
networks, mounts, secrets, published ports, privileged/host-namespace settings,
read-only roots, capability drops and credential placement are all declared once
in ``scripts/validate_phase1_containment.py``, and this module calls that
validator rather than maintaining a second list that could disagree with it.

What is added here is only what the topology validator does not cover:

* the **base/development Compose deployment presented as production** — the base
  file alone leaves ``VOSCUS_PHASE1_ENFORCEMENT`` unset and is nonconforming by
  construction, so a deployment that omits the containment overlay is not a
  Phase 1 deployment no matter what it is called;
* **alternate agent workloads** beyond the one sandbox the contract approves;
* **replica counts taken from the RUNNING containers**, because a declared
  ``deploy.replicas`` and an actual container count are different facts and only
  the second describes a deployment;
* **unpinned production images**, delegated to ``verify_image_immutability``.

HONEST BOUNDARY, stated in code as well as in the policy: validating Compose
output proves what *this* topology declares. It cannot prove that a production
orchestrator admits only conforming workloads. That gate is reported
``unavailable`` until an admission controller exists and is tested against.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

import validate_phase1_containment as topology_validator  # noqa: E402  pylint: disable=wrong-import-position
import verify_image_immutability as images  # noqa: E402  pylint: disable=wrong-import-position

POLICY_PATH = Path(__file__).resolve().parents[1] / "config" / "phase1_admission_policy.yaml"

STATUS_VERIFIED = images.STATUS_VERIFIED
STATUS_FAILED = images.STATUS_FAILED
STATUS_UNAVAILABLE = images.STATUS_UNAVAILABLE


class AdmissionEvidenceError(RuntimeError):
    """The admission evidence is malformed — abort, never degrade to a status."""


def load_policy(path: Path = POLICY_PATH) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _compose_files(topology: Mapping[str, Any]) -> list[str]:
    """Which Compose files produced this document, by basename."""
    return sorted(
        Path(str(entry)).name
        for entry in (topology.get("_compose_files") or [])
    )


def check_is_a_phase1_deployment(
    topology: Mapping[str, Any], policy: Mapping[str, Any],
    *, compose_files: Sequence[str] | None = None,
) -> list[str]:
    """Reject the development topology dressed up as production.

    Two independent signals, because either alone is weak: the containment
    overlay must be among the Compose files, and enforcement must actually be
    active on the split backends. A deployment can name the overlay and still
    have had enforcement stripped by a later file.
    """
    findings: list[str] = []
    declared = list(compose_files) if compose_files is not None else _compose_files(topology)
    if declared:
        missing = [
            required for required in policy["required_compose_files"]
            if required not in declared
        ]
        if missing:
            findings.append(
                f"the deployment omits {missing}; the base Compose file alone is the "
                "development topology and is nonconforming by construction"
            )

    services = topology.get("services") or {}
    enforcing = [
        name for name, spec in topology_validator.EXPECTED.items()
        if spec.enforcement == "required"
    ]
    for name in sorted(enforcing):
        service = services.get(name)
        if service is None:
            continue
        raw = (service.get("environment") or {}).get(topology_validator.ENFORCEMENT_VAR)
        if raw is None or str(raw).strip().lower() not in topology_validator.ENFORCEMENT_TRUE:
            findings.append(
                f"{name}: Phase 1 enforcement is not active, so this is not a "
                "production Phase 1 deployment"
            )
    return findings


def check_agent_workloads(
    topology: Mapping[str, Any], policy: Mapping[str, Any],
) -> list[str]:
    """Only the approved sandbox may run as an agent workload."""
    findings: list[str] = []
    services = set(topology.get("services") or {})
    for forbidden in policy["forbidden_agent_workloads"]:
        if forbidden in services:
            findings.append(
                f"{forbidden} is present; it is an opt-in rehearsal workload and is "
                "never part of the enforcement topology"
            )
    approved = set(policy["approved_agent_workloads"])
    known = set(topology_validator.EXPECTED)
    for name in sorted(services - known - set(policy["forbidden_agent_workloads"])):
        findings.append(f"{name} is an undeclared service and would not be admitted")
    for name in sorted(approved - services):
        findings.append(f"the approved agent workload {name} is absent")
    return findings


def check_replicas(
    running: Mapping[str, Any], policy: Mapping[str, Any],
) -> list[str]:
    """Replica counts as OBSERVED, not as declared.

    Compose's ``deploy.replicas`` states an intention. What matters is how many
    containers are actually running: a second backend replica is a second
    concurrent writer against one SQLite file, which the substrate forbids.
    """
    expected = int(policy["expected_replicas"])
    findings: list[str] = []
    for name in sorted(running):
        count = running[name]
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise AdmissionEvidenceError(
                f"{name}: replica count {count!r} is not a non-negative integer"
            )
        if count != expected:
            findings.append(
                f"{name}: {count} running replica(s), expected exactly {expected}"
            )
    missing = sorted(set(topology_validator.EXPECTED) - set(running))
    if running and missing:
        findings.append(f"no replica evidence for {missing}")
    return findings


def verify(
    topology: Mapping[str, Any],
    *,
    policy: Mapping[str, Any] | None = None,
    running_replicas: Mapping[str, Any] | None = None,
    compose_files: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Return the admission gate, plus the externally enforced gates it cannot decide."""
    policy = policy if policy is not None else load_policy()
    if not isinstance(topology.get("services"), Mapping):
        raise AdmissionEvidenceError("the topology has no services object")

    findings: list[str] = []
    # The canonical contract, reused rather than restated.
    findings += topology_validator.validate(topology)
    findings += check_is_a_phase1_deployment(
        topology, policy, compose_files=compose_files
    )
    findings += check_agent_workloads(topology, policy)

    unavailable: list[str] = []
    if running_replicas is None:
        unavailable.append(
            "no running-container evidence was supplied, so replica counts are unknown"
        )
    else:
        findings += check_replicas(running_replicas, policy)

    # Never decided here, by construction.
    for gate in policy.get("externally_enforced_gates") or []:
        unavailable.append(
            f"{gate}: a Compose document cannot establish that an orchestrator "
            "enforces admission"
        )

    if findings:
        status = STATUS_FAILED
    elif unavailable:
        status = STATUS_UNAVAILABLE
    else:
        status = STATUS_VERIFIED
    return {
        "status": status,
        "findings": sorted(findings),
        "unavailable": sorted(unavailable),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--topology", required=True, help="effective Compose JSON")
    parser.add_argument("--running", help="JSON mapping of service -> running replica count")
    args = parser.parse_args(argv)

    topology = json.loads(Path(args.topology).read_text(encoding="utf-8"))
    running = (
        json.loads(Path(args.running).read_text(encoding="utf-8"))
        if args.running else None
    )
    result = verify(topology, running_replicas=running)
    print(json.dumps(result, indent=2, sort_keys=True))
    return {STATUS_VERIFIED: 0, STATUS_FAILED: 1, STATUS_UNAVAILABLE: 2}[result["status"]]


__all__ = [
    "AdmissionEvidenceError", "load_policy", "verify",
    "check_is_a_phase1_deployment", "check_agent_workloads", "check_replicas",
    "STATUS_VERIFIED", "STATUS_FAILED", "STATUS_UNAVAILABLE", "POLICY_PATH",
]

if __name__ == "__main__":
    raise SystemExit(main())
