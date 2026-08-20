"""Deployed images are immutable, and signatures are verified rather than claimed.

Two confusions this suite exists to pin down.

A **registry manifest digest** (`name@sha256:…`) and a **Docker image ID**
(`sha256:…`) are different hashes over different objects. They are checked
against different sources and never against each other — so the tests here prove
*substitution* fails, not that equality is forbidden. Two equal strings would be
astronomically unlikely but structurally legitimate, and rejecting that would be
rejecting the wrong thing.

A **well-formed signature receipt is not a verified signature**. Nothing in an
input document can make the gate read `verified`; only a real verifier exiting
zero can. On this machine no verifier is installed, so the honest answer is
`unavailable` — and that is asserted, not worked around.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import verify_image_immutability as images  # noqa: E402

COMMIT = "a" * 40
CONTRACT_HASH = "b" * 64
PROJECT = "voscusphase0"

PUBLISHED = "nginx@sha256:" + "6" * 64
LOCAL_BUILT = f"{PROJECT}-voscus@sha256:" + "3" * 64
IMAGE_ID = "sha256:" + "d" * 64


def record(service="voscus-router", reference=PUBLISHED, repo_digests=None,
           image_id=IMAGE_ID) -> dict:
    return {
        "service": service,
        "reference": reference,
        "repo_digests": [reference] if repo_digests is None else repo_digests,
        "image_id": image_id,
    }


def verify(records, *, profile=images.PROFILE_PRODUCTION, project=PROJECT):
    return images.verify_images(
        records, profile=profile, project=project,
        source_commit=COMMIT, action_contract_sha256=CONTRACT_HASH,
    )


# ---------------------------------------------------------------------------
# References
# ---------------------------------------------------------------------------


def test_a_digest_pinned_reference_is_accepted():
    """The control."""
    result = verify([record()])
    assert result["status"] == images.STATUS_VERIFIED
    assert result["findings"] == []


@pytest.mark.parametrize(
    "reference",
    ["nginx:1.27-alpine", "nginx:latest", "nginx", "nginx@sha256:tooshort",
     "nginx@md5:" + "0" * 32, "nginx@sha256:" + "G" * 64, ""],
    ids=["pinned-tag", "latest", "bare", "short-digest", "wrong-algo",
         "non-hex", "empty"],
)
def test_a_mutable_or_malformed_reference_is_not_immutable(reference):
    assert images.is_immutable_reference(reference) is False
    with pytest.raises(images.ImageEvidenceError):
        images.parse_reference(reference)


def test_a_mutable_reference_fails_the_production_gate():
    """`nginx:1.27-alpine` is what the deployment actually declares today."""
    result = verify([record(reference="nginx:1.27-alpine", repo_digests=[])])
    assert result["status"] == images.STATUS_FAILED
    assert any("mutable reference" in finding for finding in result["findings"])


def test_a_reference_absent_from_repo_digests_is_rejected():
    """The only thing tying a declaration to what the daemon actually holds."""
    result = verify([record(repo_digests=["nginx@sha256:" + "7" * 64])])
    assert result["status"] == images.STATUS_FAILED
    assert any("absent from RepoDigests" in finding for finding in result["findings"])


def test_empty_repo_digests_is_rejected_for_a_pinned_reference():
    result = verify([record(repo_digests=[])])
    assert any("absent from RepoDigests" in finding for finding in result["findings"])


# ---------------------------------------------------------------------------
# Registry digest vs image ID — different facts, different sources
# ---------------------------------------------------------------------------


def test_the_two_identifiers_are_recorded_as_separate_fields():
    bound = verify([record()])["images"][0]
    assert bound["registry_digest"] == "sha256:" + "6" * 64
    assert bound["image_id"] == IMAGE_ID
    assert bound["registry_digest"] != bound["image_id"]


def test_equal_identifier_strings_are_not_treated_as_invalid():
    """Astronomically unlikely, but structurally legitimate.

    Rejecting a document merely because two independent hashes happen to match
    would be rejecting the wrong thing: neither value is ever checked against the
    other, so their equality carries no meaning.
    """
    digest = "sha256:" + "6" * 64
    result = verify([record(image_id=digest)])
    assert result["status"] == images.STATUS_VERIFIED


def test_substituting_the_image_id_for_the_registry_digest_fails_its_source():
    """Substitution is what must fail — because the value then disagrees.

    Putting the image ID where the reference belongs makes the reference absent
    from RepoDigests, which is the source the reference is checked against.
    """
    substituted = f"nginx@{IMAGE_ID}"
    result = verify([record(reference=substituted, repo_digests=[PUBLISHED])])
    assert result["status"] == images.STATUS_FAILED
    assert any("absent from RepoDigests" in finding for finding in result["findings"])


def test_substituting_the_registry_digest_for_the_image_id_fails_its_source():
    """And the reverse: the image ID is checked against the container's Image."""
    with pytest.raises(images.ImageEvidenceError, match="image_id"):
        verify([record(image_id="nginx@sha256:" + "6" * 64)])


@pytest.mark.parametrize(
    "image_id", ["", "sha256:short", "d" * 64, "sha512:" + "d" * 64, None, 7],
    ids=["empty", "short", "no-prefix", "wrong-algo", "none", "int"],
)
def test_a_non_canonical_image_id_aborts(image_id):
    with pytest.raises(images.ImageEvidenceError, match="image_id"):
        verify([record(image_id=image_id)])


# ---------------------------------------------------------------------------
# Locally built artifacts and the derived profile
# ---------------------------------------------------------------------------


def test_a_compose_built_repository_is_not_published():
    """Docker reports a RepoDigests entry for local builds too.

    The digest is real; the repository is a Compose project name, so nothing
    could pull it. Presence of a digest is not evidence of publication.
    """
    repository, _digest = images.parse_reference(LOCAL_BUILT)
    assert images.is_published_repository(repository, project=PROJECT) is False
    assert images.is_published_repository("nginx", project=PROJECT) is True
    assert images.is_published_repository("ghcr.io/owner/app", project=PROJECT) is True


def test_a_locally_scoped_digest_fails_the_production_gate():
    result = verify([record(service="voscus", reference=LOCAL_BUILT)])
    assert result["status"] == images.STATUS_FAILED
    assert any("locally built repository" in finding for finding in result["findings"])


def test_a_locally_scoped_digest_is_accepted_for_local_containment():
    result = verify(
        [record(service="voscus", reference=LOCAL_BUILT)],
        profile=images.PROFILE_LOCAL,
    )
    assert result["status"] == images.STATUS_VERIFIED
    assert result["profile"] == images.PROFILE_LOCAL


@pytest.mark.parametrize(
    "reference,expected",
    [(PUBLISHED, images.PROFILE_PRODUCTION),
     (LOCAL_BUILT, images.PROFILE_LOCAL),
     ("nginx:1.27-alpine", images.PROFILE_LOCAL)],
    ids=["published", "compose-built", "mutable-tag"],
)
def test_the_profile_is_derived_from_the_evidence(reference, expected):
    """Not chosen by the caller. Evidence decides what it can support."""
    assert images.derive_profile(
        [record(reference=reference)], project=PROJECT
    ) == expected


def test_one_unpinned_image_makes_the_whole_deployment_local():
    """The weakest artifact sets the ceiling."""
    assert images.derive_profile(
        [record(), record(service="voscus", reference=LOCAL_BUILT)], project=PROJECT
    ) == images.PROFILE_LOCAL


# ---------------------------------------------------------------------------
# Malformed evidence aborts rather than degrading
# ---------------------------------------------------------------------------


def test_duplicate_service_evidence_aborts():
    with pytest.raises(images.ImageEvidenceError, match="duplicate"):
        verify([record(), record()])


def test_an_unknown_field_aborts():
    entry = record()
    entry["signed_off_by"] = "me"
    with pytest.raises(images.ImageEvidenceError, match="unknown field"):
        verify([entry])


@pytest.mark.parametrize("field", sorted(images.IMAGE_FIELDS))
def test_a_missing_field_aborts(field):
    entry = record()
    del entry[field]
    with pytest.raises(images.ImageEvidenceError, match="missing field"):
        verify([entry])


def test_empty_image_evidence_aborts():
    with pytest.raises(images.ImageEvidenceError, match="no image evidence"):
        verify([])


@pytest.mark.parametrize("commit", ["", "abc", "z" * 40, None])
def test_a_non_canonical_source_commit_aborts(commit):
    with pytest.raises(images.ImageEvidenceError, match="source commit"):
        images.verify_images(
            [record()], profile=images.PROFILE_PRODUCTION, project=PROJECT,
            source_commit=commit, action_contract_sha256=CONTRACT_HASH,
        )


def test_an_unknown_profile_aborts():
    with pytest.raises(images.ImageEvidenceError, match="profile"):
        verify([record()], profile="staging")


def test_every_bound_record_carries_its_commit_and_contract_hash():
    bound = verify([record()])["images"][0]
    assert bound["source_commit"] == COMMIT
    assert bound["action_contract_sha256"] == CONTRACT_HASH


# ---------------------------------------------------------------------------
# Signatures: only a verifier can produce `verified`
# ---------------------------------------------------------------------------


def receipt(**overrides) -> dict:
    document = {
        "artifact_digest": "sha256:" + "6" * 64,
        "signer_identity": "operator@example.com",
        "issuer": "https://token.actions.githubusercontent.com",
        "verification_policy": {"rekor_url": "https://rekor.sigstore.dev"},
        "signature": "artifact.sigstore.json",
        "method": "sigstore",
    }
    document.update(overrides)
    return document


def test_a_well_formed_receipt_with_no_verifier_is_unavailable():
    """The headline signature test, and the true state of this machine.

    The document is perfectly valid. Nothing is wrong with it. There is simply no
    cryptographic verifier installed, so no signature has been verified — and the
    gate says exactly that.
    """
    result = images.verify_signature(receipt())
    assert result["status"] == images.STATUS_UNAVAILABLE
    assert "not installed" in result["detail"]


def test_no_input_field_can_assert_verification():
    """`verified: true` is an unknown field, and unknown fields are rejected.

    The verdict is produced by invoking a verifier; it is never read out of the
    document being verified.
    """
    with pytest.raises(images.ImageEvidenceError, match="unknown field"):
        images.validate_receipt(receipt(verified=True))
    assert "verified" not in images.RECEIPT_FIELDS


@pytest.mark.parametrize("field", sorted(images.RECEIPT_FIELDS - {"transparency_log_entry"}))
def test_a_receipt_missing_a_required_field_is_rejected(field):
    document = receipt()
    del document[field]
    with pytest.raises(images.ImageEvidenceError, match="missing field"):
        images.validate_receipt(document)


def test_a_receipt_without_an_artifact_digest_shape_is_rejected():
    with pytest.raises(images.ImageEvidenceError, match="artifact_digest"):
        images.validate_receipt(receipt(artifact_digest="not-a-digest"))


def test_an_unsupported_method_is_unavailable_not_verified():
    result = images.verify_signature(receipt(method="homegrown"))
    assert result["status"] == images.STATUS_UNAVAILABLE
    assert "no adapter supports" in result["detail"]


def test_a_missing_receipt_is_unavailable():
    result = images.verify_signature(None)
    assert result["status"] == images.STATUS_UNAVAILABLE


class _FakeAdapter(images.SignatureAdapter):
    """Mocks the INVOCATION of a verifier, never the verification itself."""

    name = "sigstore"
    executable = "fake-verifier"

    def __init__(self, *, installed: bool, returncode: int) -> None:
        self._installed = installed
        self._returncode = returncode
        self.argv: list[str] | None = None

    def available(self) -> bool:
        return self._installed

    def build_argv(self, receipt_document):
        return ["fake-verifier", "verify"]

    def verify(self, receipt_document):
        self.argv = self.build_argv(receipt_document)
        if not self.available():
            return images.STATUS_UNAVAILABLE, "fake-verifier is not installed"
        if self._returncode != 0:
            return images.STATUS_FAILED, "signature did not verify"
        return images.STATUS_VERIFIED, "ok"


def test_a_verifier_exiting_zero_is_the_only_route_to_verified():
    adapter = _FakeAdapter(installed=True, returncode=0)
    result = images.verify_signature(receipt(), adapters={"sigstore": adapter})
    assert result["status"] == images.STATUS_VERIFIED
    assert adapter.argv is not None, "the adapter was never actually invoked"


def test_a_verifier_rejecting_the_signature_is_failed_not_unavailable():
    adapter = _FakeAdapter(installed=True, returncode=1)
    result = images.verify_signature(receipt(), adapters={"sigstore": adapter})
    assert result["status"] == images.STATUS_FAILED


def test_an_uninstalled_verifier_is_unavailable_not_failed():
    """Missing tooling and a bad signature are different worlds."""
    adapter = _FakeAdapter(installed=False, returncode=0)
    result = images.verify_signature(receipt(), adapters={"sigstore": adapter})
    assert result["status"] == images.STATUS_UNAVAILABLE


def test_the_real_adapters_bind_identity_issuer_and_policy():
    """The argv must carry what the receipt claims, or it verifies something else."""
    document = receipt()
    argv = images.CosignAdapter().build_argv(document)
    assert document["signer_identity"] in argv
    assert document["issuer"] in argv
    assert document["verification_policy"]["rekor_url"] in argv
    assert document["signature"] in argv


def test_no_cryptographic_verifier_is_installed_on_this_machine():
    """States the environment fact the unavailable statuses above rest on."""
    assert images.CosignAdapter().available() is False
    assert images.NotationAdapter().available() is False

# ---------------------------------------------------------------------------
# Complete release-set verification
# ---------------------------------------------------------------------------


def signing_contract() -> dict:
    return {
        "signing": {
            "method": "sigstore-keyless",
            "certificate_identity": "https://github.com/owner/repo/workflow@master",
            "issuer": "https://token.actions.githubusercontent.com",
        },
        "images": [
            {"artifact": "backend", "reference": "ghcr.io/owner/backend@sha256:" + "1" * 64,
             "services": ["voscus"]},
            {"artifact": "agent", "reference": "ghcr.io/owner/agent@sha256:" + "2" * 64,
             "services": ["voscus-agent-sandbox"]},
            {"artifact": "router", "reference": "ghcr.io/owner/router@sha256:" + "3" * 64,
             "services": ["voscus-router"]},
        ],
    }


def signed_records() -> list[dict]:
    policy = signing_contract()
    return [
        record(service=entry["services"][0], reference=entry["reference"])
        for entry in policy["images"]
    ]


class _RecordingAdapter(_FakeAdapter):
    def __init__(self, *, installed=True, returncode=0):
        super().__init__(installed=installed, returncode=returncode)
        self.receipts = []

    def verify(self, receipt_document):
        self.receipts.append(dict(receipt_document))
        return super().verify(receipt_document)


def test_every_release_artifact_is_cryptographically_verified():
    adapter = _RecordingAdapter()
    result = images.verify_release_signatures(
        signed_records(), signing_contract(), adapters={"sigstore": adapter},
    )
    assert result["status"] == images.STATUS_VERIFIED
    assert result["detail"] == "3/3 release artifact signature(s) verified"
    assert len(adapter.receipts) == 3
    assert {item["signature"] for item in adapter.receipts} == {
        entry["reference"] for entry in signing_contract()["images"]
    }
    assert all(
        item["signer_identity"]
        == signing_contract()["signing"]["certificate_identity"]
        for item in adapter.receipts
    )


def test_a_missing_release_artifact_fails_even_when_other_signatures_verify():
    adapter = _RecordingAdapter()
    result = images.verify_release_signatures(
        signed_records()[:-1], signing_contract(), adapters={"sigstore": adapter},
    )
    assert result["status"] == images.STATUS_FAILED
    assert any("absent from deployment" in item for item in result["findings"])


def test_a_deployed_reference_outside_the_contract_fails():
    records = signed_records()
    records[0]["reference"] = "ghcr.io/owner/backend@sha256:" + "9" * 64
    result = images.verify_release_signatures(
        records, signing_contract(), adapters={"sigstore": _RecordingAdapter()},
    )
    assert result["status"] == images.STATUS_FAILED
    assert any("not the signed release reference" in item for item in result["findings"])


def test_missing_cosign_keeps_the_complete_signature_gate_unavailable():
    result = images.verify_release_signatures(
        signed_records(), signing_contract(),
        adapters={"sigstore": _RecordingAdapter(installed=False)},
    )
    assert result["status"] == images.STATUS_UNAVAILABLE
    assert len(result["artifacts"]) == 3
