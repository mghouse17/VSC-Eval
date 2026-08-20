"""Release signing covers every exact image and trusts only the protected workflow."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from scripts import release_signing

ROOT = Path(__file__).resolve().parents[1]
CONTRACT_PATH = ROOT / "config" / "phase1_release_images.json"
WORKFLOW_PATH = ROOT / ".github/workflows/sign-release-images.yml"


def contract() -> dict:
    return json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))


def write_json(path: Path, document: object) -> None:
    path.write_text(json.dumps(document), encoding="utf-8")


def test_repository_contract_and_release_overlay_are_identical():
    document = release_signing.load_contract()
    release_signing.validate_overlay(document)
    assert {entry["artifact"] for entry in document["images"]} == {
        "backend", "agent", "router",
    }
    assert all(
        entry["reference"].startswith("ghcr.io/mghouse17/voscus-")
        for entry in document["images"]
    )


def test_router_mirror_preserves_the_reviewed_upstream_digest():
    router = next(entry for entry in contract()["images"] if entry["artifact"] == "router")
    assert router["reference"].split("@", 1)[1] == router["upstream"].split("@", 1)[1]


def test_mutable_reference_is_rejected(tmp_path):
    document = contract()
    document["images"][0]["reference"] = "ghcr.io/mghouse17/voscus-backend:latest"
    path = tmp_path / "contract.json"
    write_json(path, document)
    with pytest.raises(release_signing.SigningContractError, match="not immutable"):
        release_signing.load_contract(path)


def test_duplicate_service_binding_is_rejected(tmp_path):
    document = contract()
    document["images"][1]["services"].append("voscus")
    path = tmp_path / "contract.json"
    write_json(path, document)
    with pytest.raises(release_signing.SigningContractError, match="duplicate service"):
        release_signing.load_contract(path)


def test_overlay_drift_is_rejected(tmp_path):
    overlay = yaml.safe_load(
        "services:\n  voscus:\n    image: example.invalid/app@sha256:" + "a" * 64
    )
    path = tmp_path / "overlay.yml"
    path.write_text(yaml.safe_dump(overlay), encoding="utf-8")
    with pytest.raises(release_signing.SigningContractError, match="does not match"):
        release_signing.validate_overlay(contract(), path)


def test_receipt_binds_each_real_verifier_output(tmp_path):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    for entry in contract()["images"]:
        write_json(evidence / f"{entry['artifact']}.json", [{"verified": entry["reference"]}])
    receipt = release_signing.build_receipt(
        contract(), evidence, commit="a" * 40, run_id="12", run_attempt="3",
    )
    assert receipt["contract_sha256"] == release_signing.sha256_file(CONTRACT_PATH)
    assert {item["artifact"] for item in receipt["images"]} == {
        "backend", "agent", "router",
    }
    assert all(len(item["verification_sha256"]) == 64 for item in receipt["images"])


def test_receipt_refuses_missing_verifier_output(tmp_path):
    with pytest.raises(release_signing.SigningContractError, match="cannot read valid JSON"):
        release_signing.build_receipt(
            contract(), tmp_path, commit="a" * 40, run_id="1", run_attempt="1",
        )


def test_signing_workflow_has_narrow_authority_and_verifies_immediately():
    workflow = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    job = workflow["jobs"]["sign-and-verify"]
    assert job["permissions"] == {
        "contents": "read", "packages": "write", "id-token": "write",
    }
    assert job["environment"] == "phase1-signing"
    assert "refs/heads/master" in job["if"]
    assert workflow["permissions"] == {}

    steps = {step["name"]: step for step in job["steps"]}
    installer = steps["Install Cosign"]
    assert installer["uses"] == (
        "sigstore/cosign-installer@6f9f17788090df1f26f669e9d70d6ae9567deba6"
    )
    run = steps["Sign every release digest and verify the signing identity"]["run"]
    signing = contract()["signing"]
    assert "cosign sign --yes" in run
    assert "cosign verify" in run
    assert signing["certificate_identity"] in steps[
        "Sign every release digest and verify the signing identity"
    ]["env"]["CERTIFICATE_IDENTITY"]
    assert signing["issuer"] == steps[
        "Sign every release digest and verify the signing identity"
    ]["env"]["OIDC_ISSUER"]
    assert "secrets.GITHUB_TOKEN" in steps["Authenticate to GHCR"]["run"]
