"""Admission and deployment controls — reusing the canonical rules, not restating them.

Two suites in one file because they share every fixture and are two halves of the
same question: would this deployment be admitted, and do its network and secret
controls hold.

The property worth stating up front is what these modules refuse to claim. A
Compose document cannot establish that an orchestrator enforces admission, and
Docker network membership is not an egress control. Both are reported
`unavailable` — never inferred — and there are tests that they stay that way.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import verify_admission_policy as admission  # noqa: E402
import verify_deployment_controls as controls  # noqa: E402
import validate_phase1_containment as topology_validator  # noqa: E402

from tests.test_containment_evidence import (  # noqa: E402
    attestation,
    conforming_topology as _base_topology,
)

POLICY = admission.load_policy()
ALL_SERVICES = sorted(topology_validator.EXPECTED)
COMPOSE_FILES = [
    "docker-compose.yml", "docker-compose.containment.yml",
    "docker-compose.release-images.yml",
]


def topology() -> dict:
    document = _base_topology()
    document["_compose_files"] = list(COMPOSE_FILES)
    return document


def replicas(**overrides) -> dict:
    counts = {name: 1 for name in ALL_SERVICES}
    counts.update(overrides)
    return counts


def verify(document=None, **kwargs):
    kwargs.setdefault("running_replicas", replicas())
    return admission.verify(document or topology(), **kwargs)


# ---------------------------------------------------------------------------
# The canonical rules are reused, not duplicated
# ---------------------------------------------------------------------------


def test_a_conforming_deployment_has_no_admission_findings():
    """Control. The only open item is the gate no Compose file can decide."""
    result = verify()
    assert result["findings"] == []
    assert result["status"] == admission.STATUS_UNAVAILABLE


def test_the_policy_does_not_restate_the_topology_contract():
    """Guards against two contracts that can disagree.

    Services, roles, networks, mounts, secrets and hardening live in
    `validate_phase1_containment`. If they reappeared here, a future edit could
    satisfy one contract while violating the other.
    """
    # Serialised VALUES only. The file's comments explain what it deliberately
    # does not restate, so searching the raw text would match that prose.
    import json as _json  # noqa: PLC0415

    values = _json.dumps(POLICY)
    for restated in ("cap_drop", "no-new-privileges", "read_only",
                     "provider_egress", "broker_mesh", "/run/secrets"):
        assert restated not in values, f"the policy restates {restated!r}"


@pytest.mark.parametrize(
    "damage",
    [lambda t: t["services"]["voscus"]["environment"].update(VOSCUS_SERVICE_ROLE="all"),
     lambda t: t["services"]["voscus"]["networks"].update(provider_egress=None),
     lambda t: t["services"]["voscus"].update(privileged=True),
     lambda t: t["services"]["voscus"].update(read_only=False)],
    ids=["wrong-role", "extra-network", "privileged", "writable-root"],
)
def test_canonical_topology_violations_fail_admission(damage):
    """Delegated to the canonical validator; proven to actually reach it."""
    document = topology()
    damage(document)
    assert verify(document)["status"] == admission.STATUS_FAILED


# ---------------------------------------------------------------------------
# The development topology presented as production
# ---------------------------------------------------------------------------


def test_the_base_compose_file_alone_is_not_a_phase1_deployment():
    document = topology()
    document["_compose_files"] = ["docker-compose.yml"]
    result = verify(document)
    assert result["status"] == admission.STATUS_FAILED
    assert any("development topology" in finding for finding in result["findings"])


@pytest.mark.parametrize("service", ["voscus", "voscus-provider-gateway",
                                     "voscus-git-transport"])
def test_enforcement_stripped_by_a_later_overlay_fails_admission(service):
    """Naming the overlay is not enough; enforcement must actually be active.

    A third Compose file can set the flag back to false while the file list
    still looks correct, which is why both signals are checked.
    """
    document = topology()
    document["services"][service]["environment"][
        topology_validator.ENFORCEMENT_VAR
    ] = "false"
    result = verify(document)
    assert result["status"] == admission.STATUS_FAILED
    assert any("enforcement is not active" in finding for finding in result["findings"])


# ---------------------------------------------------------------------------
# Workloads
# ---------------------------------------------------------------------------


def test_the_rehearsal_agent_workload_is_never_admitted():
    document = topology()
    document["services"]["voscus-production-agent"] = {"environment": {}}
    result = verify(document)
    assert any("rehearsal workload" in finding for finding in result["findings"])


def test_an_undeclared_service_is_not_admitted():
    document = topology()
    document["services"]["voscus-debug-shell"] = {"environment": {}}
    result = verify(document)
    assert any("undeclared service" in finding for finding in result["findings"])


def test_a_missing_approved_agent_workload_is_reported():
    document = topology()
    del document["services"]["voscus-agent-sandbox"]
    result = verify(document)
    assert any("agent workload" in finding and "absent" in finding
               for finding in result["findings"])


# ---------------------------------------------------------------------------
# Replicas, from the running containers
# ---------------------------------------------------------------------------


def test_replica_counts_come_from_running_containers_not_the_compose_file():
    """A declared replica count and an actual one are different facts.

    Compose declares nothing here, yet two running backends would mean two
    concurrent writers against one SQLite file — which the substrate forbids.
    """
    result = verify(running_replicas=replicas(voscus=2))
    assert result["status"] == admission.STATUS_FAILED
    assert any("2 running replica(s)" in finding for finding in result["findings"])


def test_a_stopped_service_is_a_replica_finding():
    result = verify(running_replicas=replicas(**{"voscus-router": 0}))
    assert any("0 running replica(s)" in finding for finding in result["findings"])


def test_missing_replica_evidence_for_a_service_is_reported():
    counts = replicas()
    del counts["voscus-reconciler"]
    result = verify(running_replicas=counts)
    assert any("no replica evidence" in finding for finding in result["findings"])


def test_absent_replica_evidence_is_unavailable_not_verified():
    result = admission.verify(topology(), running_replicas=None)
    assert result["status"] == admission.STATUS_UNAVAILABLE
    assert any("replica counts are unknown" in item for item in result["unavailable"])


@pytest.mark.parametrize("count", ["1", 1.0, -1, None, True])
def test_a_malformed_replica_count_aborts(count):
    """Malformed evidence aborts; it is neither a failure nor an absence."""
    with pytest.raises(admission.AdmissionEvidenceError, match="replica count"):
        verify(running_replicas=replicas(voscus=count))


def test_a_topology_without_services_aborts():
    with pytest.raises(admission.AdmissionEvidenceError, match="no services"):
        admission.verify({"name": "x"}, running_replicas=replicas())


# ---------------------------------------------------------------------------
# The gate a Compose document cannot decide
# ---------------------------------------------------------------------------


def test_orchestrator_admission_is_always_unavailable():
    """The honest boundary, asserted so it cannot quietly become a pass.

    Everything else can be conforming and this still cannot be verified: no
    Compose document establishes that a cluster admits only these workloads.
    """
    result = verify()
    assert result["findings"] == []
    assert any("orchestrator_admission_control" in item
               for item in result["unavailable"])
    assert result["status"] != admission.STATUS_VERIFIED


# ---------------------------------------------------------------------------
# Network and secret controls
# ---------------------------------------------------------------------------


def test_conforming_controls_produce_no_findings():
    result = controls.verify(attestation(), topology=topology())
    assert result["findings"] == []


def test_a_service_on_an_unexpected_network_is_rejected():
    document = attestation()
    document["services"]["voscus"]["networks"].append("provider_egress")
    result = controls.verify(document)
    assert any("attached to" in finding for finding in result["findings"])


def test_a_misplaced_credential_is_rejected():
    """The provider token in the workspace executor is the headline case."""
    document = attestation()
    document["services"]["voscus"]["mounts"].append({
        "destination": "/run/secrets/github_token", "type": "bind",
        "rw": False, "logical_source": "github_token",
    })
    result = controls.verify(document)
    assert any("holds credentials" in finding for finding in result["findings"])


def test_a_missing_credential_is_rejected():
    document = attestation()
    document["services"]["voscus-git-transport"]["mounts"] = [
        mount for mount in document["services"]["voscus-git-transport"]["mounts"]
        if mount["destination"] != "/run/secrets/git_https_token"
    ]
    result = controls.verify(document)
    assert any("holds credentials" in finding for finding in result["findings"])


def test_a_credential_supplied_as_a_value_is_rejected():
    document = topology()
    document["services"]["voscus"]["environment"]["VOSCUS_GITHUB_TOKEN"] = "ghp_real"
    result = controls.verify(attestation(), topology=document)
    assert any("carries a value" in finding for finding in result["findings"])


def test_a_secret_bearing_artifact_is_a_control_failure():
    result = controls.verify(
        attestation(), artifacts=[{"Env": ["VOSCUS_GITHUB_TOKEN=ghp_real"]}],
    )
    assert any("forbidden field" in finding for finding in result["findings"])


def test_an_attestation_without_services_aborts():
    with pytest.raises(controls.ControlEvidenceError, match="no services"):
        controls.verify({"project": "x"})


# ---------------------------------------------------------------------------
# Agent authority: absent evidence is not absent authority
# ---------------------------------------------------------------------------


def test_an_absent_agent_is_unavailable_not_a_violation():
    """The agent runs under `compose run --rm`, so it is legitimately absent.

    Calling that a failure would be wrong, and calling it a pass would be worse.
    Its negative authority is established from inside the container by PR4's
    containment probe.
    """
    findings, unavailable = controls.check_agent_authority(attestation())
    assert findings == []
    assert any("containment probe" in item for item in unavailable)


def _with_agent(**overrides) -> dict:
    document = attestation()
    entry = {
        "service": controls.AGENT_SERVICE, "image": "agent", "image_id": "sha256:" + "a" * 64,
        "read_only_root": True, "privileged": False, "cap_add": [], "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"], "pid_mode": "", "ipc_mode": "private",
        "network_mode": "agent_control", "networks": ["agent_control"],
        "published_ports": [],
        # Its own broker key, and nothing else — what EXPECTED declares for it.
        "mounts": [{"destination": "/run/secrets/agent_api_key", "type": "bind",
                    "rw": False, "logical_source": "agent_api_key"}],
    }
    entry.update(overrides)
    document["services"][controls.AGENT_SERVICE] = entry
    return document


def test_a_present_and_conforming_agent_has_no_findings():
    findings, unavailable = controls.check_agent_authority(_with_agent())
    assert findings == [] and unavailable == []


@pytest.mark.parametrize(
    "overrides,expected",
    [({"mounts": [{"destination": "/workspace", "type": "volume", "rw": True,
                   "logical_source": "voscus_workspace"}]}, "mounts /workspace"),
     ({"mounts": [{"destination": "/run/secrets/github_token", "type": "bind",
                   "rw": False, "logical_source": "github_token"}]}, "holds credentials"),
     ({"networks": ["agent_control", "broker_mesh"]}, "only agent_control"),
     ({"mounts": [{"destination": "/var/run/docker.sock", "type": "bind",
                   "rw": True, "logical_source": "docker.sock"}]}, "Docker socket")],
    ids=["workspace-mount", "provider-credential", "backend-network", "docker-socket"],
)
def test_agent_authority_violations_are_rejected(overrides, expected):
    findings, _ = controls.check_agent_authority(_with_agent(**overrides))
    assert any(expected in finding for finding in findings)


# ---------------------------------------------------------------------------
# Platform-enforced controls stay unavailable
# ---------------------------------------------------------------------------


def test_docker_network_membership_is_never_treated_as_an_egress_control():
    """The most tempting shortcut in this area, refused explicitly.

    The agent not being on `provider_egress` proves it cannot route there
    *through Docker*. It says nothing about a firewall, a proxy, or a metadata
    endpoint reachable by another path.
    """
    result = controls.verify(attestation(), topology=topology())
    assert result["status"] != controls.STATUS_VERIFIED
    names = set(result["platform_enforced"])
    assert names == {"destination_egress", "cloud_metadata", "ssh_agent", "secret_store"}
    for gate in names:
        assert any(item.startswith(f"{gate}:") for item in result["unavailable"])


def test_a_conforming_deployment_still_cannot_reach_verified_controls():
    """Because four controls can only be established in the real environment."""
    result = controls.verify(_with_agent(), topology=topology())
    assert result["findings"] == []
    assert result["status"] == controls.STATUS_UNAVAILABLE
