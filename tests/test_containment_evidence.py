"""The containment evidence set is sanitized, complete, and honest about its shape.

Every test here runs without Docker. That is the point: the sanitizer is the one
component whose failure mode is *silent* — evidence that leaks a credential still
looks like evidence — so it must be exercisable far more cheaply and far more
often than the live proof that produces it.

Two categories of document are handled deliberately differently, and the tests
mirror that split:

*Owned* documents (probes, attestation, image identity, topology verdict,
toolchain, binding) have exact schemas, so an unknown field is a failure.

*Foreign* documents — Docker's merged Compose output — do not, because that
schema grows across Docker versions. An unknown Compose field is accepted; what
is checked instead is the security semantics the evidence exists to establish.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import containment_evidence as evidence  # noqa: E402

from tests.test_validate_phase1_containment import (  # noqa: E402
    conforming_topology as canonical_topology,
)

from voscus.guarded_git.transport_security import _SENSITIVE_ENV  # noqa: E402

# The credentials the live Docker proofs actually write to disk. If any of these
# strings can be found in a serialized artifact, the evidence is unshippable.
LIVE_TEST_CREDENTIALS = (
    "agent-test-key",
    "operator-test-key",
    "github-test-token",
    "git-https-test-token",
    "x" * 32,
)


# ---------------------------------------------------------------------------
# The credential registry
# ---------------------------------------------------------------------------


def test_the_registry_covers_every_credential_the_git_transport_already_scrubs():
    """Drift guard against the tree's other credential declaration.

    ``_SENSITIVE_ENV`` holds *both* direct and file-backed names, while mapping
    membership alone yields only the keys — so the comparison is made against the
    explicit union of both halves.
    """
    assert _SENSITIVE_ENV <= evidence.REGISTERED_SENSITIVE_ENV


def test_the_admin_key_file_form_is_registered():
    """Settles the mapping choice mechanically rather than by taste.

    ``_SENSITIVE_ENV`` recognises ``VOSCUS_ADMIN_KEY_FILE``, so mapping
    ``VOSCUS_ADMIN_KEY`` to ``None`` would declare an existing file variable to
    be unexpected — and would fail the drift test above.
    """
    assert evidence.CREDENTIAL_ENV["VOSCUS_ADMIN_KEY"] == "VOSCUS_ADMIN_KEY_FILE"
    assert "VOSCUS_ADMIN_KEY_FILE" in _SENSITIVE_ENV


def test_the_registry_is_deliberately_broader_than_the_git_transports_list():
    """The asymmetry is recorded, not hidden.

    ``_SENSITIVE_ENV`` omits the agent and operator API credentials. Neither is
    set on the Git transport, so nothing is exploitable today; changing that
    module is application code and out of scope for this work. Pinning the gap
    here means it cannot widen unnoticed.
    """
    gap = evidence.REGISTERED_SENSITIVE_ENV - _SENSITIVE_ENV
    assert gap == {
        "VOSCUS_AGENT_API_KEY", "VOSCUS_AGENT_API_KEY_FILE",
        "VOSCUS_OPERATOR_API_KEY", "VOSCUS_OPERATOR_API_KEY_FILE",
        "VOSCUS_OPERATOR_KEY",
        "VOSCUS_TEST_SECRET", "VOSCUS_TEST_SECRET_FILE",
    }


def conforming_topology() -> dict:
    """A retained topology that satisfies the FULL Phase 1 contract.

    Built on the canonical fixture from ``tests/test_validate_phase1_containment``
    rather than a second hand-made minimal one. Since
    ``validate_effective_topology`` now re-runs the canonical validator, a
    fixture that only satisfied the credential rules would fail for reasons that
    have nothing to do with the property under test — and reusing the canonical
    builder means a drift in the topology contract surfaces in both suites.
    """
    topology = canonical_topology()
    topology["name"] = PROJECT
    topology["secrets"] = {"agent_keys": {"file": "agent_keys"}}
    for name, files in evidence.EXPECTED_SECRET_FILES.items():
        topology["services"][name]["environment"].update(files)
    # The canonical fixture types every mount as a volume because the topology
    # validator does not distinguish them. The evidence contract does, so the
    # types are corrected here from the same declaration the validator uses.
    for service in topology["services"].values():
        for mount in service.get("volumes") or []:
            mount["type"] = evidence.MOUNT_TYPES.get(mount["target"], mount["type"])
    # Image identity, as the real deployment declares it: the router runs an
    # explicit upstream image, everything else is Compose-built.
    for name, service in topology["services"].items():
        if name == "voscus-router":
            service["image"] = ROUTER_IMAGE
        else:
            service["build"] = {"context": "."}
    return topology


def host_pathed_topology() -> dict:
    """Conforming, but not yet redacted."""
    topology = conforming_topology()
    topology["secrets"]["agent_keys"]["file"] = "/home/runner/secrets/agent_keys"
    topology["services"]["voscus"]["build"] = {
        "context": "/home/runner/work/VoscusPhase0",
    }
    for mount in topology["services"]["voscus"]["volumes"]:
        if mount["type"] == "bind":
            mount["source"] = "/home/runner/work/policies"
    return topology


def test_the_synthetic_topology_is_accepted():
    """A control, so each rejection below is attributable to its one change."""
    assert evidence.validate_effective_topology(conforming_topology())


@pytest.mark.parametrize("variable", sorted(evidence.CREDENTIAL_ENV))
@pytest.mark.parametrize("service", sorted(evidence.EXPECTED_SECRET_FILES))
def test_every_direct_credential_is_rejected_on_every_service(variable, service):
    """11 credentials x 6 services, injected one at a time.

    A direct credential value in the topology means either a leak or a
    deployment that enforcement would have refused; both must fail here.
    """
    topology = conforming_topology()
    topology["services"][service]["environment"][variable] = "a-real-looking-secret"
    with pytest.raises(evidence.EvidenceError, match="direct credential"):
        evidence.validate_effective_topology(topology)


@pytest.mark.parametrize(
    "service",
    sorted(set(evidence.EXPECTED_SECRET_FILES) - {"voscus-agent-sandbox"}),
)
def test_an_empty_direct_credential_is_accepted(service):
    """The overlay blanks several of these deliberately; blanking is not a leak."""
    topology = conforming_topology()
    topology["services"][service]["environment"]["VOSCUS_GITHUB_TOKEN"] = ""
    assert evidence.validate_effective_topology(topology)


def test_the_agent_may_not_even_name_a_credential_variable():
    """The sandbox is held to a stricter rule than every other service.

    Elsewhere an empty direct credential is fine — the overlay blanks several
    deliberately. The agent must not carry the variable at all, empty or not,
    and the canonical validator enforces that; this pins the asymmetry so it
    cannot be relaxed by accident.
    """
    topology = conforming_topology()
    topology["services"]["voscus-agent-sandbox"]["environment"]["VOSCUS_GITHUB_TOKEN"] = ""
    with pytest.raises(evidence.EvidenceError, match="agent receives a credential"):
        evidence.validate_effective_topology(topology)


def test_an_unexpected_credential_file_variable_is_rejected():
    topology = conforming_topology()
    topology["services"]["voscus"]["environment"]["VOSCUS_GITHUB_TOKEN_FILE"] = (
        "/run/secrets/github_token"
    )
    with pytest.raises(evidence.EvidenceError, match="unexpected credential file"):
        evidence.validate_effective_topology(topology)


def test_a_required_file_variable_at_the_wrong_path_is_rejected():
    topology = conforming_topology()
    topology["services"]["voscus"]["environment"]["VOSCUS_AGENT_KEYS_FILE"] = (
        "/run/secrets/somewhere_else"
    )
    with pytest.raises(evidence.EvidenceError, match="expected"):
        evidence.validate_effective_topology(topology)


def test_a_missing_required_file_variable_is_rejected():
    topology = conforming_topology()
    del topology["services"]["voscus"]["environment"]["VOSCUS_SHELL_HMAC_KEY_FILE"]
    with pytest.raises(evidence.EvidenceError, match="missing credential file"):
        evidence.validate_effective_topology(topology)


@pytest.mark.parametrize(
    "value", ["/home/runner/work/secrets/token", "C:\\\\Users\\\\runner\\\\token"],
    ids=["posix-host", "windows-host"],
)
def test_a_file_variable_pointing_at_the_host_is_rejected(value):
    topology = conforming_topology()
    topology["services"]["voscus"]["environment"]["VOSCUS_AGENT_KEYS_FILE"] = value
    with pytest.raises(evidence.EvidenceError):
        evidence.validate_effective_topology(topology)


@pytest.mark.parametrize(
    "variable",
    ["VOSCUS_WORKFLOW_KEY_PREFIX", "VOSCUS_GIT_ASKPASS_EXECUTABLE",
     "VOSCUS_SECRET_PROVENANCE", "VOSCUS_GITHUB_ALLOWED_REPOSITORIES"],
)
def test_credential_shaped_but_harmless_variables_are_accepted(variable):
    """Proves no substring matching crept back in.

    ``VOSCUS_WORKFLOW_KEY_PREFIX`` is an idempotency prefix and
    ``VOSCUS_SECRET_PROVENANCE`` is a two-valued map of origins. A rule that
    rejected any name containing "key" or "secret" would break both.
    """
    topology = conforming_topology()
    topology["services"]["voscus"]["environment"][variable] = "a-value"
    assert evidence.validate_effective_topology(topology)


def test_an_unknown_compose_field_is_tolerated_in_the_foreign_document():
    """Compose's schema is not ours; an upgrade must not break the proof."""
    topology = conforming_topology()
    topology["services"]["voscus"]["some_future_compose_field"] = {"a": 1}
    topology["a_new_top_level_section"] = ["anything"]
    assert evidence.validate_effective_topology(topology)


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------


def test_redaction_reduces_every_known_host_path_location():
    redacted = evidence.redact_topology(host_pathed_topology())
    assert redacted["secrets"]["agent_keys"]["file"] == "agent_keys"
    assert redacted["services"]["voscus"]["build"]["context"] == "VoscusPhase0"
    binds = [m for m in redacted["services"]["voscus"]["volumes"] if m["type"] == "bind"]
    assert [m["source"] for m in binds] == ["policies"]


def test_redaction_leaves_container_paths_untouched():
    """The paths the proof is *about* must survive.

    A generic "replace anything absolute" sweep would destroy
    ``/run/secrets/...`` and ``/workspace/.git`` — which is why redaction is
    field-aware over Compose structure rather than a string substitution.
    """
    redacted = evidence.redact_topology(host_pathed_topology())
    environment = redacted["services"]["voscus"]["environment"]
    assert environment["VOSCUS_AGENT_KEYS_FILE"] == "/run/secrets/agent_keys"
    assert environment["VOSCUS_SHELL_HMAC_KEY_FILE"] == "/run/secrets/shell_hmac_key"
    targets = {m["target"] for m in redacted["services"]["voscus"]["volumes"]}
    assert "/workspace/.git" in targets


def test_an_unredacted_topology_is_rejected():
    """Redaction is load-bearing, not cosmetic."""
    with pytest.raises(evidence.EvidenceError, match="unredacted host path"):
        evidence.validate_effective_topology(host_pathed_topology())
    assert evidence.validate_effective_topology(
        evidence.redact_topology(host_pathed_topology())
    )


def test_redaction_does_not_mutate_its_input():
    original = host_pathed_topology()
    evidence.redact_topology(original)
    assert original["secrets"]["agent_keys"]["file"].startswith("/home/runner")


# ---------------------------------------------------------------------------
# The shared secret scanner
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("field", sorted(evidence.FORBIDDEN_FIELDS))
def test_a_forbidden_field_is_rejected_at_the_top_level(field):
    with pytest.raises(evidence.EvidenceError, match="forbidden field"):
        evidence.scan_for_secrets({field: "anything"})


def test_a_forbidden_field_is_rejected_when_deeply_nested():
    document = {"services": {"voscus": {"detail": {"inner": {"Env": ["A=b"]}}}}}
    with pytest.raises(evidence.EvidenceError, match="forbidden field"):
        evidence.scan_for_secrets(document)


def test_a_forbidden_field_is_rejected_inside_a_list_element():
    document = {"containers": [{"ok": 1}, {"deeper": [{"Config": {"Env": []}}]}]}
    with pytest.raises(evidence.EvidenceError, match="forbidden field"):
        evidence.scan_for_secrets(document)


def test_the_scanner_matches_exact_names_and_never_substrings():
    """``NetworkID`` and ``token_count`` must survive; ``token`` must not."""
    evidence.scan_for_secrets({"NetworkID": "abc", "token_count": 3, "keyring": []})
    with pytest.raises(evidence.EvidenceError):
        evidence.scan_for_secrets({"token": "abc"})


# ---------------------------------------------------------------------------
# Constructed attestation
# ---------------------------------------------------------------------------


PROJECT = "voscusphase0test"
ROUTER_IMAGE = "nginx:1.27-alpine"


def raw_container(service: str, project: str = PROJECT) -> dict:
    """A `docker inspect` object for one conforming service.

    Generated from ``runtime_contract`` so the fixture is conforming by
    construction and each test damages exactly one thing. It deliberately
    includes ``Config.Env`` and ``Cmd`` so the tests can prove they are dropped.
    """
    contract = evidence.runtime_contract(service)
    mounts = []
    for destination, wanted in sorted(contract["mounts"].items()):
        if wanted["type"] == "volume":
            name = f"{project}_{wanted['logical_source']}"
            mounts.append({
                "Type": "volume", "Name": name,
                "Source": f"/var/lib/docker/volumes/{name}/_data",
                "Destination": destination, "RW": wanted["rw"],
            })
        else:
            mounts.append({
                "Type": "bind",
                "Source": f"/home/runner/work/{wanted['logical_source']}",
                "Destination": destination, "RW": wanted["rw"],
            })
    bindings = {
        f"{port}/tcp": [{"HostIp": host_ip, "HostPort": "53290"}]
        for host_ip, port in contract["published"]
    }
    image = ROUTER_IMAGE if service == "voscus-router" else f"{project}-{service}"
    return {
        "Image": "sha256:" + "a" * 64,
        "Config": {
            "Image": image,
            "Labels": {
                "com.docker.compose.service": service,
                "com.docker.compose.project": project,
            },
            "Env": [
                "VOSCUS_GITHUB_TOKEN=github-test-token",
                "VOSCUS_SHELL_HMAC_KEY=" + "x" * 32,
            ],
            "Cmd": ["python", "-m", "voscus"],
        },
        "HostConfig": {
            "ReadonlyRootfs": True, "Privileged": False, "CapAdd": None,
            "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges:true"],
            "PidMode": "", "IpcMode": "private", "NetworkMode": "broker_mesh",
            "PortBindings": bindings,
        },
        "NetworkSettings": {
            "Networks": {
                f"{project}_{network}": {"NetworkID": "n1"}
                for network in sorted(contract["networks"])
            }
        },
        "Mounts": mounts,
    }


def attestation(project: str = PROJECT) -> dict:
    return evidence.build_attestation(
        [raw_container(name, project) for name in sorted(evidence.ATTESTED_SERVICES)]
    )


def test_the_attestation_is_constructed_and_drops_the_raw_docker_fields():
    document = attestation()
    serialized = evidence.serialize(document).decode("utf-8")
    assert "Env" not in serialized
    assert "Cmd" not in serialized
    assert "NetworkID" not in serialized
    assert set(document["services"]) == set(evidence.ATTESTED_SERVICES)


@pytest.mark.parametrize("credential", LIVE_TEST_CREDENTIALS)
def test_no_live_test_credential_survives_into_the_attestation(credential):
    """The strings the Docker proofs actually write, searched for literally."""
    assert credential not in evidence.serialize(attestation()).decode("utf-8")


def test_named_volumes_carry_their_logical_identity():
    """`source_basename` was useless here: every volume resolves to `_data`."""
    mounts = {m["destination"]: m for m in attestation()["services"]["voscus"]["mounts"]}
    assert mounts["/workspace/.git"]["logical_source"] == "voscus_git_metadata"
    assert mounts["/workspace/.git"]["type"] == "volume"
    assert mounts["/workspace/.git"]["rw"] is False
    assert mounts["/app/policies"]["logical_source"] == "policies"
    assert mounts["/run/secrets/agent_keys"]["logical_source"] == "agent_keys"


def test_a_mount_rejects_unknown_fields():
    document = attestation()
    document["services"]["voscus"]["mounts"][0]["undeclared"] = "value"
    with pytest.raises(evidence.EvidenceError, match="unknown field"):
        evidence.validate_runtime_attestation(document)


@pytest.mark.parametrize("value", ["false", 1, 0, None])
def test_a_mount_requires_a_real_boolean_rw(value):
    document = attestation()
    target = next(
        mount for mount in document["services"]["voscus"]["mounts"]
        if mount["destination"] == "/workspace"
    )
    target["rw"] = value
    with pytest.raises(evidence.EvidenceError, match="rw must be a boolean"):
        evidence.validate_runtime_attestation(document)


@pytest.mark.parametrize("field", ["destination", "type", "logical_source"])
def test_a_mount_requires_non_empty_string_identity_fields(field):
    document = attestation()
    document["services"]["voscus"]["mounts"][0][field] = ""
    with pytest.raises(evidence.EvidenceError, match="non-empty string"):
        evidence.validate_runtime_attestation(document)


def test_an_attestation_missing_a_service_is_rejected():
    containers = [raw_container(name) for name in sorted(evidence.ATTESTED_SERVICES)][:-1]
    with pytest.raises(evidence.EvidenceError, match="expected"):
        evidence.build_attestation(containers)


def test_a_container_without_a_compose_label_is_rejected():
    broken = raw_container("voscus")
    broken["Config"]["Labels"] = {}
    with pytest.raises(evidence.EvidenceError, match="compose service label"):
        evidence.build_attestation([broken])


def test_image_identity_is_derived_from_the_attestation():
    """Derived, so the two documents cannot disagree at the source."""
    identity = evidence.build_image_identity(attestation())
    for name, entry in identity["services"].items():
        assert entry["image_id"] == attestation()["services"][name]["image_id"]


@pytest.mark.parametrize(
    "image_id",
    ["sha256:", "sha256:" + "a" * 63, "sha256:" + "A" * 64, "not-a-digest"],
)
def test_image_identity_requires_a_canonical_immutable_id(image_id):
    document = evidence.build_image_identity(attestation())
    document["services"]["voscus"]["image_id"] = image_id
    with pytest.raises(evidence.EvidenceError, match="exactly 64 lowercase hex"):
        evidence.validate_image_identity(document)


def test_runtime_attestation_requires_a_canonical_immutable_image_id():
    document = attestation()
    document["services"]["voscus"]["image_id"] = "sha256:"
    with pytest.raises(evidence.EvidenceError, match="exactly 64 lowercase hex"):
        evidence.validate_runtime_attestation(document)


@pytest.mark.parametrize("validator_name", ["attestation", "identity"])
def test_owned_image_names_must_be_non_empty_printable_strings(validator_name):
    runtime = attestation()
    if validator_name == "attestation":
        runtime["services"]["voscus"]["image"] = ""
        validator, document = evidence.validate_runtime_attestation, runtime
    else:
        document = evidence.build_image_identity(runtime)
        document["services"]["voscus"]["image"] = "bad\nimage"
        validator = evidence.validate_image_identity
    with pytest.raises(evidence.EvidenceError, match="non-empty|string|control"):
        validator(document)


# ---------------------------------------------------------------------------
# Owned schemas reject unknown fields
# ---------------------------------------------------------------------------


def probe(phase: str = "initial") -> dict:
    report = {
        "brokered_create": "applied", "create_decision": "WARN",
        "create_operation_id": "op_create", "path": "proof.txt",
        "brokered_overwrite": (
            "approval_pending" if phase == "initial" else "applied"
        ),
        "approval_id": "approval-1",
    }
    if phase == "approved":
        report["overwrite_decision"] = "ESCALATE"
        report["overwrite_operation_id"] = "op_overwrite"
    return evidence.build_probe_evidence(report, phase)


def topology_validation() -> dict:
    return evidence.build_topology_validation(
        findings=[], source_sha256="a" * 64, retained_sha256="b" * 64,
    )


OWNED = {
    "probe": (lambda: probe(), evidence.validate_probe),
    "runtime_attestation": (attestation, evidence.validate_runtime_attestation),
    "image_identity": (
        lambda: evidence.build_image_identity(attestation()),
        evidence.validate_image_identity,
    ),
    "topology_validation": (topology_validation, evidence.validate_topology_validation),
    "toolchain": (
        lambda: {"docker": {"client_version": "1", "server_version": "1"},
                 "compose": {"version": "v2"}},
        evidence.validate_toolchain,
    ),
    "binding": (
        lambda: evidence.record_binding(commit="a" * 40, run_id="1", run_attempt="1"),
        evidence.validate_binding,
    ),
}


@pytest.mark.parametrize("name", sorted(OWNED))
def test_each_owned_document_rejects_an_unknown_field(name):
    build, validator = OWNED[name]
    document = dict(build())
    document["something_nobody_declared"] = "value"
    with pytest.raises(evidence.EvidenceError, match="unknown field"):
        validator(document)


@pytest.mark.parametrize("name", sorted(OWNED))
def test_each_owned_document_is_accepted_when_intact(name):
    build, validator = OWNED[name]
    assert validator(build())


def test_a_probe_without_an_approval_id_is_rejected():
    """Both phases must carry it, or the two cannot be linked to one approval."""
    document = dict(probe("approved"))
    document["approval_id"] = ""
    with pytest.raises(evidence.EvidenceError, match="approval_id"):
        evidence.validate_probe(document)


def test_a_probe_with_an_unrecognised_phase_is_rejected():
    document = dict(probe())
    document["phase"] = "third"
    with pytest.raises(evidence.EvidenceError, match="phase"):
        evidence.validate_probe(document)


@pytest.mark.parametrize(
    "damage,match",
    [
        ({"conforming": False}, "conforming"),
        ({"findings": ["something"]}, "findings"),
        ({"retained_redacted_sha256": ("A" * 64)}, "SHA-256"),
        ({"validated_source_sha256": "short"}, "SHA-256"),
        ({"redaction_version": "99"}, "redaction_version"),
        ({"validator_contract_version": "99"}, "validator_contract_version"),
    ],
    ids=["not-conforming", "has-findings", "uppercase-digest", "short-digest",
         "bad-redaction-version", "bad-validator-version"],
)
def test_topology_validation_rejects_each_damaged_field(damage, match):
    document = {**topology_validation(), **damage}
    with pytest.raises(evidence.EvidenceError, match=match):
        evidence.validate_topology_validation(document)


def test_toolchain_must_be_one_object_with_both_halves():
    """The concatenated-JSON bug, pinned so it cannot return."""
    with pytest.raises(evidence.EvidenceError, match="missing field"):
        evidence.validate_toolchain({"docker": {"client_version": "1",
                                                "server_version": "1"}})
    raw = '{"Client":{"Version":"1"}}\n{"version":"v2"}\n'
    with pytest.raises(json.JSONDecodeError):
        json.loads(raw)


# ---------------------------------------------------------------------------
# Determinism and completeness
# ---------------------------------------------------------------------------


def test_serialization_is_byte_stable_regardless_of_key_order():
    first = evidence.serialize({"b": 1, "a": {"d": 2, "c": 3}})
    second = evidence.serialize({"a": {"c": 3, "d": 2}, "b": 1})
    assert first == second
    assert first.endswith(b"\n")


def complete_evidence(directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    built = attestation()
    evidence.write_evidence(directory / "probe-initial.json", probe("initial"))
    evidence.write_evidence(directory / "probe-approved.json", probe("approved"))
    evidence.write_evidence(directory / "runtime-attestation.json", built)
    evidence.write_evidence(
        directory / "image-identity.json", evidence.build_image_identity(built)
    )
    evidence.write_evidence(
        directory / "effective-topology.json",
        evidence.redact_topology(conforming_topology()),
    )
    evidence.write_evidence(
        directory / "topology-validation.json", topology_validation()
    )
    evidence.write_evidence(directory / "toolchain.json", OWNED["toolchain"][0]())
    evidence.write_evidence(directory / "binding.json", OWNED["binding"][0]())
    return directory


def test_a_complete_evidence_set_verifies(tmp_path):
    assert evidence.verify_evidence_set(complete_evidence(tmp_path)) == []


@pytest.mark.parametrize("missing", evidence.REQUIRED_EVIDENCE)
def test_every_required_file_is_required(tmp_path, missing):
    directory = complete_evidence(tmp_path)
    (directory / missing).unlink()
    problems = evidence.verify_evidence_set(directory)
    assert any(missing in problem for problem in problems)


@pytest.mark.parametrize("corrupted", evidence.REQUIRED_EVIDENCE)
def test_malformed_json_fails_verification(tmp_path, corrupted):
    directory = complete_evidence(tmp_path)
    (directory / corrupted).write_text("{not json", encoding="utf-8")
    problems = evidence.verify_evidence_set(directory)
    assert any(corrupted in problem for problem in problems)


def test_a_secret_bearing_document_fails_verification(tmp_path):
    directory = complete_evidence(tmp_path)
    document = json.loads((directory / "binding.json").read_text(encoding="utf-8"))
    document["Env"] = ["VOSCUS_GITHUB_TOKEN=github-test-token"]
    (directory / "binding.json").write_bytes(evidence.serialize(document))
    problems = evidence.verify_evidence_set(directory)
    assert any("binding.json" in problem for problem in problems)


@pytest.mark.parametrize("credential", LIVE_TEST_CREDENTIALS)
def test_no_live_test_credential_appears_in_any_serialized_artifact(tmp_path, credential):
    directory = complete_evidence(tmp_path)
    for name in evidence.REQUIRED_EVIDENCE:
        text = (directory / name).read_text(encoding="utf-8")
        assert credential not in text, f"{name} leaks {credential!r}"


def test_the_cli_verify_command_fails_closed(tmp_path, capsys):
    directory = complete_evidence(tmp_path)
    assert evidence.main(["verify", "--directory", str(directory)]) == 0
    (directory / "toolchain.json").unlink()
    assert evidence.main(["verify", "--directory", str(directory)]) == 1
    assert "toolchain.json is missing" in capsys.readouterr().err


def test_the_cli_records_a_binding_its_own_validator_accepts(tmp_path):
    output = tmp_path / "binding.json"
    assert evidence.main([
        "record-binding", "--commit", "c" * 40, "--run-id", "42",
        "--run-attempt", "2", "--output", str(output),
    ]) == 0
    assert evidence.validate_binding(
        json.loads(output.read_text(encoding="utf-8"))
    )["run_attempt"] == "2"


# ---------------------------------------------------------------------------
# The retained topology is re-checked against the canonical contract
# ---------------------------------------------------------------------------
#
# `topology-validation.json` saying `conforming: true` is a claim the proof
# makes; the retained topology is the thing itself. These prove the artifact is
# held to the same contract that gated startup, so a rewritten topology fails
# even when every digest around it has been recomputed to agree.


def _weaken(mutation):
    topology = conforming_topology()
    mutation(topology)
    return topology


def _drop_enforcement(topology):
    del topology["services"]["voscus"]["environment"][
        evidence.topology_validator.ENFORCEMENT_VAR
    ]


def _disable_enforcement(topology):
    topology["services"]["voscus"]["environment"][
        evidence.topology_validator.ENFORCEMENT_VAR
    ] = "false"


def _wrong_role(topology):
    topology["services"]["voscus"]["environment"]["VOSCUS_SERVICE_ROLE"] = "all"


def _unexpected_service(topology):
    topology["services"]["voscus-debug-shell"] = {"environment": {}}


def _missing_service(topology):
    del topology["services"]["voscus-reconciler"]


def _unexpected_network(topology):
    topology["services"]["voscus"]["networks"]["provider_egress"] = None


def _network_not_internal(topology):
    topology["networks"]["broker_mesh"]["internal"] = False


def _missing_network(topology):
    del topology["networks"]["agent_control"]


def _unexpected_mount(topology):
    topology["services"]["voscus"]["volumes"].append(
        {"type": "bind", "source": "extra", "target": "/opt/extra", "read_only": False}
    )


def _wrong_mount_access(topology):
    for mount in topology["services"]["voscus"]["volumes"]:
        if mount["target"] == "/workspace/.git":
            mount["read_only"] = False


def _unexpected_secret(topology):
    topology["services"]["voscus"]["secrets"].append({"source": "github_token"})


def _unexpected_published_port(topology):
    topology["services"]["voscus"]["ports"] = [
        {"host_ip": "0.0.0.0", "target": 5000, "published": "5000"}
    ]


def _privileged(topology):
    topology["services"]["voscus"]["privileged"] = True


def _host_namespace(topology):
    topology["services"]["voscus"]["pid"] = "host"


def _writable_root(topology):
    topology["services"]["voscus"]["read_only"] = False


def _no_cap_drop(topology):
    topology["services"]["voscus"]["cap_drop"] = ["NET_RAW"]


def _allows_escalation(topology):
    topology["services"]["voscus"]["security_opt"] = []


def _direct_credential(topology):
    topology["services"]["voscus"]["environment"]["VOSCUS_GITHUB_TOKEN"] = "ghp_real"


def _bad_credential_file(topology):
    topology["services"]["voscus"]["environment"]["VOSCUS_AGENT_KEYS_FILE"] = (
        "/home/runner/agent_keys"
    )


def _unredacted_host_path(topology):
    topology["secrets"]["agent_keys"]["file"] = "/home/runner/secrets/agent_keys"


TOPOLOGY_WEAKENINGS = {
    "enforcement missing": _drop_enforcement,
    "enforcement false": _disable_enforcement,
    "wrong service role": _wrong_role,
    "unexpected service": _unexpected_service,
    "missing service": _missing_service,
    "unexpected network": _unexpected_network,
    "network not internal": _network_not_internal,
    "missing network": _missing_network,
    "unexpected mount": _unexpected_mount,
    "wrong mount access": _wrong_mount_access,
    "unexpected secret": _unexpected_secret,
    "unexpected published port": _unexpected_published_port,
    "privileged": _privileged,
    "host namespace": _host_namespace,
    "writable root": _writable_root,
    "capabilities retained": _no_cap_drop,
    "privilege escalation allowed": _allows_escalation,
    "direct credential": _direct_credential,
    "credential file on the host": _bad_credential_file,
    "unredacted host path": _unredacted_host_path,
}


@pytest.mark.parametrize(
    "label", sorted(TOPOLOGY_WEAKENINGS), ids=sorted(TOPOLOGY_WEAKENINGS)
)
def test_a_weakened_retained_topology_is_rejected(label):
    with pytest.raises(evidence.EvidenceError):
        evidence.validate_effective_topology(_weaken(TOPOLOGY_WEAKENINGS[label]))


# ---------------------------------------------------------------------------
# The runtime contract is derived once, and pinned independently
# ---------------------------------------------------------------------------


def test_the_derived_runtime_contract_matches_an_independent_declaration():
    """Derived from EXPECTED so the deployment is declared once — and pinned here.

    Written out by hand on purpose. Deriving keeps the topology and runtime
    checks from disagreeing; this table is the independent statement that makes a
    change to ``EXPECTED`` still cost a human edit, exactly as
    ``CREDENTIAL_ENV`` is pinned against ``_SENSITIVE_ENV``.
    """
    expected = {
        "voscus": {
            "networks": {"broker_mesh"},
            "published": (),
            "mounts": {
                "/app/data": ("volume", True, "voscus_data"),
                "/app/policies": ("bind", False, "policies"),
                "/workspace": ("volume", True, "voscus_workspace"),
                "/workspace/.git": ("volume", False, "voscus_git_metadata"),
                "/run/secrets/agent_keys": ("bind", False, "agent_keys"),
                "/run/secrets/operator_keys": ("bind", False, "operator_keys"),
                "/run/secrets/shell_hmac_key": ("bind", False, "shell_hmac_key"),
            },
        },
        "voscus-provider-gateway": {
            "networks": {"broker_mesh", "provider_egress"},
            "published": (),
            "mounts": {
                "/app/data": ("volume", True, "voscus_data"),
                "/app/policies": ("bind", False, "policies"),
                "/run/secrets/agent_keys": ("bind", False, "agent_keys"),
                "/run/secrets/operator_keys": ("bind", False, "operator_keys"),
                "/run/secrets/github_token": ("bind", False, "github_token"),
            },
        },
        "voscus-git-transport": {
            "networks": {"broker_mesh", "provider_egress"},
            "published": (),
            "mounts": {
                "/app/data": ("volume", True, "voscus_data"),
                "/app/policies": ("bind", False, "policies"),
                "/workspace": ("volume", True, "voscus_workspace"),
                # The ONLY writable Git metadata mount in the deployment.
                "/workspace/.git": ("volume", True, "voscus_git_metadata"),
                "/run/secrets/agent_keys": ("bind", False, "agent_keys"),
                "/run/secrets/git_https_token": ("bind", False, "git_https_token"),
            },
        },
        "voscus-router": {
            "networks": {"agent_control", "broker_mesh"},
            "published": (("127.0.0.1", 8080),),
            "mounts": {
                "/etc/nginx/nginx.conf": ("bind", False, "nginx.conf"),
            },
        },
    }
    assert set(expected) == set(evidence.ATTESTED_SERVICES)
    for service, wanted in sorted(expected.items()):
        contract = evidence.runtime_contract(service)
        assert contract["networks"] == wanted["networks"], service
        assert contract["published"] == wanted["published"], service
        derived = {
            destination: (entry["type"], entry["rw"], entry["logical_source"])
            for destination, entry in contract["mounts"].items()
        }
        assert derived == wanted["mounts"], service


# ---------------------------------------------------------------------------
# The attestation enforces runtime security values
# ---------------------------------------------------------------------------


def _mutate_attestation(mutation, service: str = "voscus"):
    document = attestation()
    mutation(document["services"][service], document)
    return document


def _mount(entry, destination):
    return next(m for m in entry["mounts"] if m["destination"] == destination)


ATTESTATION_WEAKENINGS = {
    "privileged": lambda e, d: e.update(privileged=True),
    "writable root": lambda e, d: e.update(read_only_root=False),
    "capability added": lambda e, d: e.update(cap_add=["NET_ADMIN"]),
    "cap_drop not ALL": lambda e, d: e.update(cap_drop=["NET_RAW"]),
    "no cap_drop": lambda e, d: e.update(cap_drop=[]),
    "escalation allowed": lambda e, d: e.update(security_opt=[]),
    "host pid": lambda e, d: e.update(pid_mode="host"),
    "host ipc": lambda e, d: e.update(ipc_mode="host"),
    "host network": lambda e, d: e.update(network_mode="host"),
    "unexpected network": lambda e, d: e["networks"].append("provider_egress"),
    "missing network": lambda e, d: e["networks"].clear(),
    "unexpected mount": lambda e, d: e["mounts"].append(
        {"destination": "/opt/extra", "type": "bind", "rw": True,
         "logical_source": "extra"}),
    "missing mount": lambda e, d: e["mounts"].pop(),
    "docker socket": lambda e, d: _mount(e, "/app/policies").update(
        destination="/var/run/docker.sock"),
    "git metadata writable": lambda e, d: _mount(e, "/workspace/.git").update(rw=True),
    "secret mount writable": lambda e, d: _mount(e, "/run/secrets/agent_keys").update(
        rw=True),
    "wrong volume identity": lambda e, d: _mount(e, "/workspace/.git").update(
        logical_source="voscus_workspace"),
    "bind substituted for volume": lambda e, d: _mount(e, "/workspace/.git").update(
        type="bind"),
    "volume substituted for bind": lambda e, d: _mount(e, "/app/policies").update(
        type="volume"),
    "wrong policies source": lambda e, d: _mount(e, "/app/policies").update(
        logical_source="attacker_policies"),
    "unsupported mount type": lambda e, d: _mount(e, "/app/data").update(type="tmpfs"),
    "duplicate destination": lambda e, d: e["mounts"].append(dict(e["mounts"][0])),
    "secret at the wrong destination": lambda e, d: _mount(
        e, "/run/secrets/agent_keys").update(destination="/run/secrets/github_token"),
    "service name mismatch": lambda e, d: e.update(service="somebody-else"),
}


@pytest.mark.parametrize(
    "label", sorted(ATTESTATION_WEAKENINGS), ids=sorted(ATTESTATION_WEAKENINGS)
)
def test_a_weakened_runtime_attestation_is_rejected(label):
    document = _mutate_attestation(ATTESTATION_WEAKENINGS[label])
    with pytest.raises(evidence.EvidenceError):
        evidence.validate_runtime_attestation(document)


def test_a_non_loopback_published_port_is_rejected():
    document = attestation()
    document["services"]["voscus-router"]["published_ports"][0]["host_ip"] = "0.0.0.0"
    with pytest.raises(evidence.EvidenceError, match="not loopback"):
        evidence.validate_runtime_attestation(document)


def test_a_backend_publishing_a_port_is_rejected():
    document = attestation()
    document["services"]["voscus"]["published_ports"].append(
        {"host_ip": "127.0.0.1", "host_port": 5000, "container_port": "5000/tcp"}
    )
    with pytest.raises(evidence.EvidenceError, match="publishes"):
        evidence.validate_runtime_attestation(document)


@pytest.mark.parametrize(
    "port", [0, 65536, -1, "53290", 1.5], ids=["zero", "too-big", "negative",
                                               "string", "float"],
)
def test_an_invalid_host_port_is_rejected(port):
    document = attestation()
    document["services"]["voscus-router"]["published_ports"][0]["host_port"] = port
    with pytest.raises(evidence.EvidenceError, match="host_port"):
        evidence.validate_runtime_attestation(document)


def test_a_misplaced_credential_mount_is_rejected():
    """The provider token appearing in the workspace executor is the headline case."""
    document = attestation()
    document["services"]["voscus"]["mounts"].append({
        "destination": "/run/secrets/github_token", "type": "bind", "rw": False,
        "logical_source": "github_token",
    })
    with pytest.raises(evidence.EvidenceError, match="unexpected mount"):
        evidence.validate_runtime_attestation(document)


def test_containers_from_different_projects_are_rejected():
    """Caught by the network prefix check before the project tally even runs.

    Both defences are real; the earlier one simply fires first and says more.
    The second is exercised below with a container whose networks agree.
    """
    containers = [raw_container(name) for name in sorted(evidence.ATTESTED_SERVICES)]
    containers[0]["Config"]["Labels"]["com.docker.compose.project"] = "somewhere-else"
    with pytest.raises(evidence.EvidenceError, match="not part of project"):
        evidence.build_attestation(containers)


def test_a_project_tally_mismatch_is_rejected_on_its_own():
    """The project label disagreeing while every prefix still resolves."""
    containers = [raw_container(name) for name in sorted(evidence.ATTESTED_SERVICES)]
    other = raw_container("voscus", project="somewhere-else")
    containers[0] = other
    with pytest.raises(evidence.EvidenceError, match="differing compose projects"):
        evidence.build_attestation(containers)


def test_a_container_without_a_project_label_is_rejected():
    container = raw_container("voscus")
    del container["Config"]["Labels"]["com.docker.compose.project"]
    with pytest.raises(evidence.EvidenceError, match="no compose project label"):
        evidence.build_attestation([container])


def test_a_volume_without_a_name_is_rejected():
    """`Source` is `/var/lib/docker/volumes/{Name}/_data`, so `Name` is the identity."""
    container = raw_container("voscus")
    for mount in container["Mounts"]:
        if mount["Type"] == "volume":
            mount["Name"] = ""
    with pytest.raises(evidence.EvidenceError, match="has no name"):
        evidence.build_attestation([container])


def test_a_volume_from_another_project_is_rejected():
    container = raw_container("voscus")
    for mount in container["Mounts"]:
        if mount["Type"] == "volume":
            mount["Name"] = "otherproject_voscus_data"
    with pytest.raises(evidence.EvidenceError, match="not part of project"):
        evidence.build_attestation([container])


def test_a_network_from_another_project_is_rejected():
    container = raw_container("voscus")
    container["NetworkSettings"]["Networks"] = {"otherproject_broker_mesh": {}}
    with pytest.raises(evidence.EvidenceError, match="not part of project"):
        evidence.build_attestation([container])


def test_the_attestation_records_logical_networks_not_prefixed_ones():
    assert attestation()["services"]["voscus"]["networks"] == ["broker_mesh"]
    assert attestation()["project"] == PROJECT


# ---------------------------------------------------------------------------
# Toolchain versions must be real
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("field", ["client_version", "server_version"])
@pytest.mark.parametrize(
    "value", ["", "   ", None, 7, "1.0\n2.0", "x" * 65, "1.0\x00"],
    ids=["empty", "whitespace", "none", "int", "newline", "oversized", "nul"],
)
def test_an_unusable_docker_version_is_rejected(field, value):
    document = {"docker": {"client_version": "1", "server_version": "1"},
                "compose": {"version": "v2"}}
    document["docker"][field] = value
    with pytest.raises(evidence.EvidenceError, match="toolchain.docker"):
        evidence.validate_toolchain(document)


@pytest.mark.parametrize(
    "value", ["", "   ", None, 7, "v2\n", "x" * 65],
    ids=["empty", "whitespace", "none", "int", "newline", "oversized"],
)
def test_an_unusable_compose_version_is_rejected(value):
    document = {"docker": {"client_version": "1", "server_version": "1"},
                "compose": {"version": value}}
    with pytest.raises(evidence.EvidenceError, match="toolchain.compose"):
        evidence.validate_toolchain(document)


# ---------------------------------------------------------------------------
# Capture starts from nothing
# ---------------------------------------------------------------------------


def test_stale_evidence_is_removed_before_capture(tmp_path):
    """Gitignored artifacts survive indefinitely and would fake completeness."""
    containment = tmp_path / ".docker-evidence" / "containment"
    containment.mkdir(parents=True)
    for name in evidence.REQUIRED_EVIDENCE:
        (containment / name).write_text('{"stale": true}', encoding="utf-8")
    assert evidence.verify_evidence_set(containment), "fixture is not stale enough"

    result = evidence.reset_evidence_directory(tmp_path)

    assert result == containment.resolve()
    assert list(result.iterdir()) == []


def test_resetting_leaves_sibling_evidence_untouched(tmp_path):
    """PR3 owns `.docker-evidence/control-plane-outage`; it must survive."""
    outage = tmp_path / ".docker-evidence" / "control-plane-outage"
    outage.mkdir(parents=True)
    (outage / "baseline.json").write_text("{}", encoding="utf-8")
    (tmp_path / ".docker-evidence" / "containment").mkdir()

    evidence.reset_evidence_directory(tmp_path)

    assert (outage / "baseline.json").is_file()


def test_resetting_creates_the_directory_when_absent(tmp_path):
    result = evidence.reset_evidence_directory(tmp_path)
    assert result.is_dir()
    assert list(result.iterdir()) == []


def test_resetting_refuses_a_target_outside_the_evidence_root(tmp_path, monkeypatch):
    """A guard against this ever being pointed somewhere destructive."""
    monkeypatch.setattr(evidence, "EVIDENCE_DIRNAME", "..")
    with pytest.raises(evidence.EvidenceError, match="refusing to reset"):
        evidence.reset_evidence_directory(tmp_path)
