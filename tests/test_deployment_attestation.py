"""The deployment attestation and the release binding.

Both layers in one suite, because they are one chain and share every fixture.

Three claims are load-bearing and each has its own test:

* the environment **profile is derived from evidence** — a `production` claim
  over Compose-built images is refused outright, not downgraded;
* `local-containment` has a **structural ceiling** and can never reach
  `deployment_verified: true`;
* malformed, cross-commit or inconsistent evidence **aborts** generation rather
  than degrading to `failed` or `unavailable`, which describe honest deployment
  states rather than corrupt inputs.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import containment_evidence as evidence  # noqa: E402
import deployment_attestation as attest  # noqa: E402
import deployment_release_binding as binding  # noqa: E402
import verify_image_immutability as images  # noqa: E402

from tests.test_containment_evidence import (  # noqa: E402
    PROJECT,
    ROUTER_IMAGE,
    attestation as runtime_attestation,
    conforming_topology,
)

COMMIT = "a" * 40
REPOSITORY = {"id": 1241199640, "full_name": "mghouse17/VoscusMaster"}
OPERATOR = "operator@example.com"


def write(path: Path, document) -> Path:
    return evidence.write_evidence(path, document)


def manifest_document(commit: str = COMMIT) -> dict:
    return {"schema_version": "1.4", "source": {
        "commit": commit, "repository": REPOSITORY["full_name"],
        "run_id": "9", "run_attempt": "1",
    }}


def local_image_evidence(runtime) -> list[dict]:
    """Compose-built images: a digest exists but the repository is local-only."""
    records = []
    for service, entry in sorted(runtime["services"].items()):
        reference = entry["image"]
        digest = f"{reference}@sha256:" + "3" * 64
        records.append({
            "service": service, "reference": reference,
            "repo_digests": [digest], "image_id": entry["image_id"],
        })
    return records


def production_image_evidence(runtime) -> list[dict]:
    """Every image pinned to a published registry digest."""
    records = []
    for index, (service, entry) in enumerate(sorted(runtime["services"].items())):
        reference = f"ghcr.io/mghouse17/{service}@sha256:" + f"{index}" * 64
        records.append({
            "service": service, "reference": reference,
            "repo_digests": [reference], "image_id": entry["image_id"],
        })
    return records


@pytest.fixture(name="evidence_set")
def _evidence_set(tmp_path):
    runtime = runtime_attestation()
    topology = conforming_topology()
    topology["name"] = PROJECT
    paths = {
        "release_manifest": write(tmp_path / "manifest.json", manifest_document()),
        "effective_topology": write(tmp_path / "topology.json", topology),
        "runtime_attestation": write(tmp_path / "runtime.json", runtime),
    }
    return {"paths": paths, "runtime": runtime, "topology": topology, "dir": tmp_path}


def build(evidence_set, **overrides):
    kwargs = {
        "commit": COMMIT,
        "repository": REPOSITORY,
        **evidence_set["paths"],
        "image_evidence": local_image_evidence(evidence_set["runtime"]),
        "running_replicas": {name: 1 for name in attest.admission.topology_validator.EXPECTED},
        "rules_export": None,
        "signature_receipt": None,
        "operator": OPERATOR,
        "operator_provenance": attest.PROVENANCE_SELF,
        "generated_at": "2026-08-19T00:00:00+00:00",
    }
    kwargs.update(overrides)
    return attest.build_attestation(**kwargs)


# ---------------------------------------------------------------------------
# Profile derivation and the structural ceiling
# ---------------------------------------------------------------------------


def test_compose_built_images_derive_the_local_profile(evidence_set):
    document = build(evidence_set)
    assert document["environment"]["profile"] == images.PROFILE_LOCAL


def test_a_production_claim_over_local_evidence_is_refused(evidence_set):
    """Refused, not downgraded. A label must not select weaker semantics."""
    with pytest.raises(attest.AttestationError, match="refusing a 'production' claim"):
        build(evidence_set, claimed_profile=images.PROFILE_PRODUCTION)


def test_a_matching_claim_is_accepted(evidence_set):
    document = build(evidence_set, claimed_profile=images.PROFILE_LOCAL)
    assert document["environment"]["profile"] == images.PROFILE_LOCAL


def test_local_containment_can_never_be_deployment_verified(evidence_set):
    """The ceiling is structural, not a policy setting.

    Even if every gate somehow read `verified`, local artifacts are not what
    production would run, so the verdict stays false.
    """
    document = build(evidence_set)
    assert document["deployment_verified"] is False
    document["gates"] = {
        name: {"status": attest.STATUS_VERIFIED} for name in attest.GATES
    }
    problems = attest.verify_attestation({**document, "deployment_verified": True})
    assert any("can never reach a verified deployment" in item for item in problems)


def test_published_images_derive_the_production_profile(evidence_set):
    document = build(
        evidence_set, image_evidence=production_image_evidence(evidence_set["runtime"]),
    )
    assert document["environment"]["profile"] == images.PROFILE_PRODUCTION
    # Still not verified: the external gates below remain unavailable here.
    assert document["deployment_verified"] is False



def test_the_local_ceiling_holds_even_when_every_gate_is_verified(
    evidence_set, monkeypatch,
):
    """Isolates the ceiling from the gates that are merely unavailable here.

    Without this the ceiling is untested: on this machine the repository-rules
    and signature gates are `unavailable` anyway, so the verdict would be false
    even if the profile check were deleted. Every gate is forced to `verified`
    so that the profile is the ONLY thing keeping the verdict false — which is
    exactly the claim `local-containment` makes.
    """
    monkeypatch.setattr(
        attest.repo_rules, "evaluate",
        lambda *_a, **_k: {"status": attest.STATUS_VERIFIED, "reason": None,
                           "failures": [], "unavailable": []},
    )
    monkeypatch.setattr(
        attest.images, "verify_signature",
        lambda *_a, **_k: {"status": attest.STATUS_VERIFIED, "method": "sigstore",
                           "detail": "ok"},
    )
    monkeypatch.setattr(
        attest.admission, "verify",
        lambda *_a, **_k: {"status": attest.STATUS_VERIFIED, "findings": [],
                           "unavailable": []},
    )
    monkeypatch.setattr(
        attest.controls, "verify",
        lambda *_a, **_k: {"status": attest.STATUS_VERIFIED, "findings": [],
                           "unavailable": [], "platform_enforced": []},
    )

    document = build(evidence_set)
    assert document["environment"]["profile"] == images.PROFILE_LOCAL
    assert all(
        gate["status"] == attest.STATUS_VERIFIED
        for gate in document["gates"].values()
    ), "the fixture failed to force every gate verified"
    assert document["deployment_verified"] is False, (
        "local-containment reached a verified deployment; the ceiling is gone"
    )

# ---------------------------------------------------------------------------
# Gate semantics
# ---------------------------------------------------------------------------


def test_every_declared_gate_is_present_and_three_valued(evidence_set):
    gates = build(evidence_set)["gates"]
    assert set(gates) == set(attest.GATES)
    for name, gate in gates.items():
        assert gate["status"] in (
            attest.STATUS_VERIFIED, attest.STATUS_FAILED, attest.STATUS_UNAVAILABLE
        ), name


def test_absent_repository_rules_are_unavailable_not_verified(evidence_set):
    gate = build(evidence_set)["gates"]["repository_rules"]
    assert gate["status"] == attest.STATUS_UNAVAILABLE
    assert "no repository rules export" in gate["reason"]


def test_an_absent_signature_is_unavailable_not_verified(evidence_set):
    gate = build(evidence_set)["gates"]["signature"]
    assert gate["status"] == attest.STATUS_UNAVAILABLE


def test_a_well_formed_receipt_without_a_verifier_is_still_unavailable(evidence_set):
    """No document can make the signature gate read verified."""
    receipt = {
        "artifact_digest": "sha256:" + "6" * 64, "signer_identity": "me",
        "issuer": "https://issuer", "verification_policy": {},
        "signature": "bundle.json", "method": "sigstore",
    }
    gate = build(evidence_set, signature_receipt=receipt)["gates"]["signature"]
    assert gate["status"] == attest.STATUS_UNAVAILABLE


def test_unavailable_gates_never_yield_a_verified_deployment(evidence_set):
    document = build(
        evidence_set, image_evidence=production_image_evidence(evidence_set["runtime"]),
    )
    statuses = {gate["status"] for gate in document["gates"].values()}
    assert attest.STATUS_UNAVAILABLE in statuses
    assert document["deployment_verified"] is False


# ---------------------------------------------------------------------------
# Bad evidence aborts rather than degrading
# ---------------------------------------------------------------------------


def test_cross_commit_evidence_aborts(evidence_set):
    write(evidence_set["paths"]["release_manifest"], manifest_document(commit="b" * 40))
    with pytest.raises(attest.AttestationError, match="cross-commit"):
        build(evidence_set)


def test_a_project_mismatch_between_topology_and_runtime_aborts(evidence_set):
    topology = dict(evidence_set["topology"])
    topology["name"] = "another-project"
    write(evidence_set["paths"]["effective_topology"], topology)
    with pytest.raises(attest.AttestationError, match="inconsistent evidence"):
        build(evidence_set)


def test_invalid_retained_evidence_aborts(evidence_set):
    runtime = json.loads(
        evidence_set["paths"]["runtime_attestation"].read_text(encoding="utf-8")
    )
    runtime["services"]["voscus"]["privileged"] = True
    write(evidence_set["paths"]["runtime_attestation"], runtime)
    with pytest.raises(attest.AttestationError, match="retained evidence is invalid"):
        build(evidence_set)


def test_malformed_json_aborts(evidence_set):
    evidence_set["paths"]["release_manifest"].write_text("{not json", encoding="utf-8")
    with pytest.raises(attest.AttestationError, match="not readable JSON"):
        build(evidence_set)


def test_duplicate_image_evidence_aborts(evidence_set):
    records = local_image_evidence(evidence_set["runtime"])
    with pytest.raises(images.ImageEvidenceError, match="duplicate"):
        build(evidence_set, image_evidence=records + [records[0]])


def test_an_unknown_operator_provenance_aborts(evidence_set):
    with pytest.raises(attest.AttestationError, match="operator provenance"):
        build(evidence_set, operator_provenance="trust-me")


def test_an_empty_operator_identity_aborts(evidence_set):
    with pytest.raises(attest.AttestationError, match="operator identity"):
        build(evidence_set, operator="   ")


# ---------------------------------------------------------------------------
# Construction, redaction and atomicity
# ---------------------------------------------------------------------------


def test_operator_identity_records_its_provenance(evidence_set):
    """A name typed on a command line is not an authenticated identity."""
    document = build(evidence_set)
    assert document["operator"] == {
        "identity": OPERATOR, "provenance": attest.PROVENANCE_SELF,
    }


def test_the_runtime_projection_is_allowlisted_not_embedded(evidence_set):
    """Raw inspect fields must not reach the document even before redaction."""
    document = build(evidence_set)
    serialised = evidence.serialize(document).decode("utf-8")
    for raw in ("Config", "Env", "HostConfig", "Mounts", "RepoTags"):
        assert raw not in serialised
    entry = document["runtime"]["voscus"]
    assert set(entry) == {
        "image", "image_id", "read_only_root", "privileged", "networks",
        "published_ports", "mount_destinations",
    }


@pytest.mark.parametrize(
    "credential",
    ["agent-test-key", "operator-test-key", "github-test-token",
     "git-https-test-token", "x" * 32],
)
def test_no_live_credential_appears_in_the_attestation(evidence_set, credential):
    serialised = evidence.serialize(build(evidence_set)).decode("utf-8")
    assert credential not in serialised


def test_the_attestation_is_written_atomically(evidence_set, tmp_path):
    """A partial document must never be readable at the destination."""
    target = tmp_path / "nested" / "attestation.json"
    document = build(evidence_set)
    attest.write_atomically(target, document)
    assert json.loads(target.read_text(encoding="utf-8")) == document
    assert not list(target.parent.glob("*.tmp"))


def test_a_failed_write_leaves_no_temporary_file(evidence_set, tmp_path, monkeypatch):
    target = tmp_path / "attestation.json"

    def _boom(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(attest.os, "replace", _boom)
    with pytest.raises(OSError):
        attest.write_atomically(target, build(evidence_set))
    assert not target.exists()
    assert not list(tmp_path.glob("*.tmp"))


def test_digests_bind_the_contract_and_the_retained_artifacts(evidence_set):
    document = build(evidence_set)
    assert document["action_contract_sha256"] == attest.sha256_file(
        attest.ACTION_CONTRACT_PATH
    )
    assert document["release_manifest_sha256"] == attest.sha256_file(
        evidence_set["paths"]["release_manifest"]
    )
    assert document["effective_topology_sha256"] == attest.sha256_file(
        evidence_set["paths"]["effective_topology"]
    )


# ---------------------------------------------------------------------------
# Verification and tamper rejection
# ---------------------------------------------------------------------------


def test_a_freshly_built_attestation_verifies(evidence_set):
    document = build(evidence_set)
    assert attest.verify_attestation(document, artifacts=evidence_set["paths"]) == []


def test_a_tampered_digest_is_rejected(evidence_set):
    document = build(evidence_set)
    document["release_manifest_sha256"] = "0" * 64
    problems = attest.verify_attestation(document, artifacts=evidence_set["paths"])
    assert any("release_manifest_sha256" in item for item in problems)


def test_a_tampered_action_contract_hash_is_rejected(evidence_set):
    document = build(evidence_set)
    document["action_contract_sha256"] = "0" * 64
    problems = attest.verify_attestation(document)
    assert any("action_contract_sha256" in item for item in problems)


@pytest.mark.parametrize("field", sorted(attest.REQUIRED_FIELDS))
def test_a_missing_field_is_rejected(evidence_set, field):
    document = build(evidence_set)
    del document[field]
    assert any("missing field" in item for item in attest.verify_attestation(document))


def test_an_unknown_field_is_rejected(evidence_set):
    document = build(evidence_set)
    document["signed_off"] = True
    assert any("unknown field" in item for item in attest.verify_attestation(document))


def test_an_unknown_gate_status_is_rejected(evidence_set):
    document = build(evidence_set)
    document["gates"]["signature"]["status"] = "probably-fine"
    assert any("unknown status" in item for item in attest.verify_attestation(document))


def test_a_verified_verdict_with_an_unverified_gate_is_rejected(evidence_set):
    document = build(evidence_set)
    document["deployment_verified"] = True
    problems = attest.verify_attestation(document)
    assert any("while a gate is not verified" in item for item in problems)


def test_a_secret_bearing_attestation_is_rejected(evidence_set):
    document = build(evidence_set)
    document["runtime"]["Env"] = ["VOSCUS_GITHUB_TOKEN=ghp_real"]
    assert any("forbidden field" in item for item in attest.verify_attestation(document))


# ---------------------------------------------------------------------------
# The three-layer binding
# ---------------------------------------------------------------------------


def test_a_binding_without_an_attestation_is_a_readiness_binding(evidence_set):
    """Not the final release record, and it says so in its own type field."""
    document = binding.build_binding(
        release_manifest=evidence_set["paths"]["release_manifest"],
    )
    assert document["binding_type"] == binding.BINDING_READINESS
    # Present and false, never omitted.
    assert "deployment_verified" in document
    assert document["deployment_verified"] is False
    assert "no deployment attestation" in document["reason"]


def test_a_local_containment_attestation_still_yields_a_readiness_binding(evidence_set):
    path = attest.write_atomically(
        evidence_set["dir"] / "attestation.json", build(evidence_set)
    )
    document = binding.build_binding(
        release_manifest=evidence_set["paths"]["release_manifest"],
        deployment_attestation=path,
    )
    assert document["binding_type"] == binding.BINDING_READINESS
    assert document["deployment_verified"] is False
    assert "can never reach a verified deployment" in document["reason"]


def test_a_readiness_binding_can_never_claim_the_release_type(evidence_set):
    document = binding.build_binding(
        release_manifest=evidence_set["paths"]["release_manifest"],
    )
    document["binding_type"] = binding.BINDING_RELEASE
    problems = binding.verify_binding(document)
    assert any("must be deployment-verified" in item for item in problems)


def test_a_readiness_binding_cannot_be_deployment_verified(evidence_set):
    document = binding.build_binding(
        release_manifest=evidence_set["paths"]["release_manifest"],
    )
    document["deployment_verified"] = True
    problems = binding.verify_binding(document)
    assert any("cannot be deployment-verified" in item for item in problems)


def test_a_cross_commit_binding_aborts(evidence_set):
    path = attest.write_atomically(
        evidence_set["dir"] / "attestation.json", build(evidence_set)
    )
    write(evidence_set["paths"]["release_manifest"], manifest_document(commit="c" * 40))
    with pytest.raises(binding.BindingError, match="cross-commit"):
        binding.build_binding(
            release_manifest=evidence_set["paths"]["release_manifest"],
            deployment_attestation=path,
        )


def test_a_binding_over_a_different_manifest_aborts(evidence_set, tmp_path):
    path = attest.write_atomically(
        evidence_set["dir"] / "attestation.json", build(evidence_set)
    )
    other = write(tmp_path / "other-manifest.json", {
        **manifest_document(), "extra": "changes the hash",
    })
    with pytest.raises(binding.BindingError, match="different release manifest"):
        binding.build_binding(release_manifest=other, deployment_attestation=path)


def test_an_inconsistent_attestation_aborts_the_binding(evidence_set):
    document = build(evidence_set)
    document["gates"]["signature"]["status"] = "made-up"
    path = attest.write_atomically(evidence_set["dir"] / "attestation.json", document)
    with pytest.raises(binding.BindingError, match="not internally consistent"):
        binding.build_binding(
            release_manifest=evidence_set["paths"]["release_manifest"],
            deployment_attestation=path,
        )


def test_a_binding_verifies_against_its_retained_artifacts(evidence_set):
    document = binding.build_binding(
        release_manifest=evidence_set["paths"]["release_manifest"],
    )
    assert binding.verify_binding(document, artifacts={
        "release_manifest": evidence_set["paths"]["release_manifest"],
    }) == []


def test_a_tampered_binding_digest_is_rejected(evidence_set):
    document = binding.build_binding(
        release_manifest=evidence_set["paths"]["release_manifest"],
    )
    document["release_manifest_sha256"] = "0" * 64
    problems = binding.verify_binding(document, artifacts={
        "release_manifest": evidence_set["paths"]["release_manifest"],
    })
    assert any("release_manifest_sha256" in item for item in problems)


def test_the_manifest_is_never_rewritten_by_the_binding(evidence_set):
    """The whole reason for three layers instead of two."""
    before = evidence_set["paths"]["release_manifest"].read_bytes()
    binding.build_binding(release_manifest=evidence_set["paths"]["release_manifest"])
    assert evidence_set["paths"]["release_manifest"].read_bytes() == before


# ---------------------------------------------------------------------------
# Live collection helpers, exercised without Docker
# ---------------------------------------------------------------------------


def test_repo_digests_are_collected_from_the_image_not_the_container(evidence_set):
    """`RepoDigests` lives on the image, so a second inspection is required."""
    calls: list[list[str]] = []

    def runner(argv):
        calls.append(list(argv))
        return json.dumps([f"{ROUTER_IMAGE.split(':')[0]}@sha256:" + "6" * 64])

    records = attest.collect_image_evidence(evidence_set["runtime"], runner=runner)
    assert all(argv[:3] == ["docker", "image", "inspect"] for argv in calls)
    assert len(records) == len(evidence_set["runtime"]["services"])
    assert all(record["repo_digests"] for record in records)


def test_replicas_are_counted_from_running_containers(evidence_set):
    def runner(_argv):
        return "voscus\nvoscus\nvoscus-router\n"

    counts = attest.collect_replicas(PROJECT, runner=runner)
    assert counts == {"voscus": 2, "voscus-router": 1}
