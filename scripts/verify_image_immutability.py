#!/usr/bin/env python3
"""Verify that deployed images are immutable, and that signatures are real.

Two confusions this module exists to prevent.

**A registry manifest digest is not a Docker image ID.**
``name@sha256:<manifest digest>`` and ``sha256:<image config ID>`` are different
hashes over different objects: the first identifies a manifest in a registry, the
second identifies an image's config blob locally. PR4 validates the image ID
(``containment_evidence.build_attestation``); treating that as proof of a
published artifact would be wrong. Both are carried here, and **each is checked
only against its own source** — the reference against ``RepoDigests``, the image
ID against the container's ``Image``. No relationship between them is asserted in
either direction; they are simply different facts.

**Parsing a signature receipt is not verifying a signature.**
A document saying ``"verified": true`` proves nothing, and neither does a
well-formed cosign- or notation-shaped receipt. An adapter must actually invoke a
cryptographic verifier. With no verifier installed the gate is ``unavailable``,
which is the honest state on a machine without cosign or notation.

The environment profile is **derived from the evidence**, never chosen by the
caller: images built locally with no published digest *are* ``local-containment``,
and no flag can promote them.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess  # nosec B404 - fixed argv, never a shell
from typing import Any, Mapping, Sequence

PROFILE_LOCAL = "local-containment"
PROFILE_PRODUCTION = "production"
PROFILES = (PROFILE_LOCAL, PROFILE_PRODUCTION)

STATUS_VERIFIED = "verified"
STATUS_FAILED = "failed"
STATUS_UNAVAILABLE = "unavailable"

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
REFERENCE_RE = re.compile(r"^(?P<repository>[^@\s]+)@(?P<digest>sha256:[0-9a-f]{64})$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")

IMAGE_FIELDS = frozenset({"service", "reference", "repo_digests", "image_id"})

# A receipt describes what a verifier was asked to check. It deliberately has no
# `verified` field: the verdict is produced by invoking a verifier, never read
# out of the input.
RECEIPT_FIELDS = frozenset({
    "artifact_digest", "signer_identity", "issuer", "verification_policy",
    "signature", "method", "transparency_log_entry",
})
REQUIRED_RECEIPT_FIELDS = frozenset({
    "artifact_digest", "signer_identity", "issuer", "verification_policy",
    "signature", "method",
})


class ImageEvidenceError(RuntimeError):
    """The image evidence is malformed — attestation must abort, not degrade."""


def parse_reference(reference: object) -> tuple[str, str]:
    """Split ``repository@sha256:…`` or reject a mutable reference.

    A tag — ``:latest``, ``:1.27-alpine``, or a bare name — names something the
    registry is free to repoint tomorrow, so it can never identify a deployed
    artifact after the fact.
    """
    if not isinstance(reference, str) or not reference.strip():
        raise ImageEvidenceError(f"image reference {reference!r} is not a string")
    match = REFERENCE_RE.match(reference.strip())
    if match is None:
        raise ImageEvidenceError(
            f"image reference {reference!r} is not immutable; a digest-pinned "
            "repository@sha256:<64 hex> reference is required"
        )
    return match.group("repository"), match.group("digest")


def is_immutable_reference(reference: object) -> bool:
    try:
        parse_reference(reference)
    except ImageEvidenceError:
        return False
    return True


def is_published_repository(repository: str, *, project: str | None) -> bool:
    """Whether a repository component names a registry, not a local build.

    Compose names a built image ``{project}-{service}`` and Docker will still
    report a ``RepoDigests`` entry for it. That digest is real but the repository
    is local-only, so it is not something a production deployment could pull.
    """
    if project and repository.startswith(f"{project}-"):
        return False
    # A published repository is either namespaced (`owner/name`) or carries a
    # registry host (`registry.example.com/name`). A bare single segment is a
    # Docker Hub official image, which is also legitimately published.
    return bool(repository) and "@" not in repository


def _validate_image_record(record: Mapping[str, Any]) -> None:
    unknown = sorted(set(record) - IMAGE_FIELDS)
    if unknown:
        raise ImageEvidenceError(f"image record carries unknown field(s) {unknown}")
    missing = sorted(IMAGE_FIELDS - set(record))
    if missing:
        raise ImageEvidenceError(f"image record is missing field(s) {missing}")
    if not isinstance(record["service"], str) or not record["service"].strip():
        raise ImageEvidenceError("image record has no service name")
    image_id = record["image_id"]
    if not isinstance(image_id, str) or not DIGEST_RE.match(image_id):
        raise ImageEvidenceError(
            f"{record['service']}: image_id {image_id!r} is not a canonical "
            "sha256:<64 hex> identifier"
        )
    if not isinstance(record["repo_digests"], (list, tuple)):
        raise ImageEvidenceError(f"{record['service']}: repo_digests must be a list")


def derive_profile(images: Sequence[Mapping[str, Any]], *, project: str | None) -> str:
    """The profile the evidence supports — not the one anybody asked for.

    Every image must be pinned to a published registry digest for the evidence to
    support ``production``. One Compose-built image is enough to make the whole
    deployment ``local-containment``.
    """
    for record in images:
        reference = record.get("reference")
        if not is_immutable_reference(reference):
            return PROFILE_LOCAL
        repository, _digest = parse_reference(reference)
        if not is_published_repository(repository, project=project):
            return PROFILE_LOCAL
    return PROFILE_PRODUCTION


def verify_images(
    images: Sequence[Mapping[str, Any]],
    *,
    profile: str,
    project: str | None = None,
    source_commit: str,
    action_contract_sha256: str,
) -> dict[str, Any]:
    """Bind each image to its sources and report the gate.

    Malformed records raise rather than returning ``failed``: a record that is
    not even shaped like image evidence cannot describe a deployment state, and
    emitting an attestation over it would launder the corruption.
    """
    if profile not in PROFILES:
        raise ImageEvidenceError(f"unknown environment profile {profile!r}")
    if not isinstance(source_commit, str) or not SHA_RE.match(source_commit):
        raise ImageEvidenceError(f"source commit {source_commit!r} is not a 40-hex SHA")
    if not isinstance(action_contract_sha256, str) or not re.fullmatch(
        r"[0-9a-f]{64}", action_contract_sha256
    ):
        raise ImageEvidenceError("action contract hash is not a canonical SHA-256")
    if not images:
        raise ImageEvidenceError("no image evidence was supplied")

    seen: set[str] = set()
    findings: list[str] = []
    bound: list[dict[str, Any]] = []

    for record in images:
        _validate_image_record(record)
        service = str(record["service"])
        if service in seen:
            raise ImageEvidenceError(f"duplicate image evidence for {service}")
        seen.add(service)

        reference = record["reference"]
        repo_digests = [str(item) for item in record["repo_digests"]]
        registry_digest: str | None = None

        if is_immutable_reference(reference):
            repository, registry_digest = parse_reference(reference)
            # The declared reference must appear VERBATIM in RepoDigests. This is
            # the only thing that ties the declaration to what the daemon holds.
            if reference not in repo_digests:
                findings.append(
                    f"{service}: declared reference {reference!r} is absent from "
                    f"RepoDigests {repo_digests}"
                )
            if profile == PROFILE_PRODUCTION and not is_published_repository(
                repository, project=project
            ):
                findings.append(
                    f"{service}: {repository!r} is a locally built repository, not a "
                    "published registry artifact"
                )
        elif profile == PROFILE_PRODUCTION:
            findings.append(
                f"{service}: {reference!r} is a mutable reference and cannot identify "
                "a production artifact"
            )

        bound.append({
            "service": service,
            "reference": reference,
            # Distinct fields from distinct sources. Never compared to each other.
            "registry_digest": registry_digest,
            "image_id": record["image_id"],
            "source_commit": source_commit,
            "action_contract_sha256": action_contract_sha256,
        })

    status = STATUS_FAILED if findings else STATUS_VERIFIED
    return {
        "status": status,
        "profile": profile,
        "images": sorted(bound, key=lambda entry: entry["service"]),
        "findings": sorted(findings),
    }


# ---------------------------------------------------------------------------
# Signature verification — adapters that actually verify
# ---------------------------------------------------------------------------


def validate_receipt(receipt: Mapping[str, Any]) -> Mapping[str, Any]:
    """Shape-check a receipt. This is NOT verification and never sets a verdict."""
    if not isinstance(receipt, Mapping):
        raise ImageEvidenceError("signature receipt is not an object")
    unknown = sorted(set(receipt) - RECEIPT_FIELDS)
    if unknown:
        # `verified` lands here on purpose: a verdict is produced, never supplied.
        raise ImageEvidenceError(f"signature receipt carries unknown field(s) {unknown}")
    missing = sorted(REQUIRED_RECEIPT_FIELDS - set(receipt))
    if missing:
        raise ImageEvidenceError(f"signature receipt is missing field(s) {missing}")
    if not DIGEST_RE.match(str(receipt["artifact_digest"])):
        raise ImageEvidenceError("signature receipt artifact_digest is not a sha256 digest")
    return receipt


class SignatureAdapter:
    """Invokes a real cryptographic verifier, or reports itself unavailable."""

    name = "abstract"
    executable = ""
    argv_template: tuple[str, ...] = ()

    def available(self) -> bool:
        return bool(self.executable) and shutil.which(self.executable) is not None

    def build_argv(self, receipt: Mapping[str, Any]) -> list[str]:
        raise NotImplementedError

    def verify(self, receipt: Mapping[str, Any]) -> tuple[str, str]:
        """Return ``(status, detail)``. Only a successful invocation verifies."""
        if not self.available():
            return STATUS_UNAVAILABLE, f"{self.executable or self.name} is not installed"
        result = subprocess.run(  # nosec B603 - fixed argv, never a shell
            self.build_argv(receipt), capture_output=True, text=True, check=False,
            stdin=subprocess.DEVNULL,
        )
        if result.returncode != 0:
            return STATUS_FAILED, result.stderr.strip()[:300] or "verification failed"
        return STATUS_VERIFIED, result.stdout.strip()[:300]


class CosignAdapter(SignatureAdapter):
    """sigstore/cosign keyless or key-based verification."""

    name = "sigstore"
    executable = "cosign"

    def build_argv(self, receipt: Mapping[str, Any]) -> list[str]:
        policy = receipt["verification_policy"] or {}
        return [
            self.executable, "verify",
            "--certificate-identity", str(receipt["signer_identity"]),
            "--certificate-oidc-issuer", str(receipt["issuer"]),
            *(["--rekor-url", str(policy["rekor_url"])] if isinstance(policy, Mapping)
              and policy.get("rekor_url") else []),
            str(receipt["signature"]),
        ]


class NotationAdapter(SignatureAdapter):
    """CNCF Notation verification against a declared trust policy."""

    name = "notation"
    executable = "notation"

    def build_argv(self, receipt: Mapping[str, Any]) -> list[str]:
        return [self.executable, "verify", str(receipt["signature"])]


ADAPTERS: Mapping[str, SignatureAdapter] = {
    CosignAdapter.name: CosignAdapter(),
    NotationAdapter.name: NotationAdapter(),
}


def verify_signature(
    receipt: Mapping[str, Any] | None,
    *,
    adapters: Mapping[str, SignatureAdapter] | None = None,
) -> dict[str, Any]:
    """Verify one artifact signature through a real verifier, or report why not.

    There is no path from a well-formed document to ``verified``. The only way to
    reach it is a verifier exiting zero.
    """
    if receipt is None:
        return {
            "status": STATUS_UNAVAILABLE, "method": None,
            "detail": "no signature receipt was supplied",
        }
    validate_receipt(receipt)
    method = str(receipt["method"])
    registry = adapters if adapters is not None else ADAPTERS
    adapter = registry.get(method)
    if adapter is None:
        return {
            "status": STATUS_UNAVAILABLE, "method": method,
            "detail": f"no adapter supports verification method {method!r}",
        }
    status, detail = adapter.verify(receipt)
    return {"status": status, "method": method, "detail": detail}



def _release_bindings(
    contract: Mapping[str, Any],
) -> tuple[Mapping[str, Any], list[Mapping[str, Any]], dict[str, str]]:
    """Validate and expand the repository-owned release image bindings."""
    signing = contract.get("signing")
    entries = contract.get("images")
    if not isinstance(signing, Mapping) or not isinstance(entries, list):
        raise ImageEvidenceError("release signing contract is malformed")
    if signing.get("method") != "sigstore-keyless":
        raise ImageEvidenceError("release signing method is not sigstore-keyless")

    expected: dict[str, str] = {}
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise ImageEvidenceError("release signing image entry is malformed")
        reference = entry.get("reference")
        services = entry.get("services")
        if not isinstance(reference, str) or not isinstance(services, list):
            raise ImageEvidenceError("release signing image binding is malformed")
        parse_reference(reference)
        for service in services:
            if not isinstance(service, str) or service in expected:
                raise ImageEvidenceError("release signing service binding is invalid")
            expected[service] = reference
    return signing, entries, expected


def _release_mapping_findings(
    expected: Mapping[str, str], observed: Mapping[str, str], require_complete: bool,
) -> list[str]:
    findings = [
        f"{service}: no release signature policy exists"
        if service not in expected
        else f"{service}: deployed reference is not the signed release reference"
        for service, reference in sorted(observed.items())
        if service not in expected or expected[service] != reference
    ]
    if not require_complete:
        return findings
    deployed_references = set(observed.values())
    findings.extend(
        f"{service}: signed release artifact is absent from deployment"
        for service in sorted(set(expected) - set(observed))
        if expected[service] not in deployed_references
    )
    return findings


def _verify_release_artifacts(
    entries: Sequence[Mapping[str, Any]], signing: Mapping[str, Any],
    deployed_references: set[str], adapters: Mapping[str, SignatureAdapter] | None,
    require_complete: bool,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    verified_references: set[str] = set()
    for entry in entries:
        reference = str(entry["reference"])
        if reference in verified_references:
            continue
        verified_references.add(reference)
        if not require_complete and reference not in deployed_references:
            continue
        _repository, digest = parse_reference(reference)
        result = verify_signature({
            "artifact_digest": digest,
            "signer_identity": signing.get("certificate_identity"),
            "issuer": signing.get("issuer"),
            "verification_policy": signing.get("verification_policy") or {},
            "signature": reference,
            "method": "sigstore",
        }, adapters=adapters)
        results.append({
            "artifact": entry.get("artifact"), "reference": reference, **result,
        })
    return results


def verify_release_signatures(
    image_records: Sequence[Mapping[str, Any]],
    contract: Mapping[str, Any],
    *,
    adapters: Mapping[str, SignatureAdapter] | None = None,
    require_complete: bool = True,
) -> dict[str, Any]:
    """Cryptographically verify the repository-owned signed release set."""
    signing, entries, expected = _release_bindings(contract)
    observed = {
        str(record.get("service")): str(record.get("reference"))
        for record in image_records
    }
    findings = _release_mapping_findings(expected, observed, require_complete)
    results = _verify_release_artifacts(
        entries, signing, set(observed.values()), adapters, require_complete,
    )

    if findings or any(item["status"] == STATUS_FAILED for item in results):
        status = STATUS_FAILED
    elif any(item["status"] == STATUS_UNAVAILABLE for item in results):
        status = STATUS_UNAVAILABLE
    else:
        status = STATUS_VERIFIED
    verified = sum(item["status"] == STATUS_VERIFIED for item in results)
    return {
        "status": status,
        "method": "sigstore",
        "detail": f"{verified}/{len(results)} release artifact signature(s) verified",
        "findings": sorted(findings),
        "artifacts": results,
    }


def main(argv: Sequence[str] | None = None) -> int:
    """CLI over a JSON document holding image evidence and optional receipts."""
    import argparse  # pylint: disable=import-outside-toplevel

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--evidence", required=True, help="path to image evidence JSON")
    parser.add_argument("--profile", choices=PROFILES, help="claimed environment profile")
    args = parser.parse_args(argv)

    from pathlib import Path  # pylint: disable=import-outside-toplevel

    document = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
    images = document["images"]
    project = document.get("project")
    derived = derive_profile(images, project=project)
    if args.profile and args.profile != derived:
        print(
            f"refusing a {args.profile!r} claim: the evidence supports {derived!r}",
        )
        return 1
    result = verify_images(
        images, profile=derived, project=project,
        source_commit=document["source_commit"],
        action_contract_sha256=document["action_contract_sha256"],
    )
    result["signature"] = verify_signature(document.get("signature_receipt"))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == STATUS_VERIFIED else 1


__all__ = [
    "PROFILE_LOCAL", "PROFILE_PRODUCTION", "PROFILES",
    "STATUS_VERIFIED", "STATUS_FAILED", "STATUS_UNAVAILABLE",
    "ImageEvidenceError", "parse_reference", "is_immutable_reference",
    "is_published_repository", "derive_profile", "verify_images",
    "validate_receipt", "verify_signature", "verify_release_signatures", "SignatureAdapter",
    "CosignAdapter", "NotationAdapter", "ADAPTERS",
    "IMAGE_FIELDS", "RECEIPT_FIELDS",
]

if __name__ == "__main__":
    raise SystemExit(main())
