#!/usr/bin/env python3
"""Produce and verify a Phase 1 deployment attestation.

Three properties distinguish this from a summary document.

**The environment profile is derived from the evidence, never claimed.** Asking
for ``--environment production`` over Compose-built images is refused outright
rather than downgraded, and ``local-containment`` carries a structural ceiling:
it can never produce ``deployment_verified: true``. That is not a policy setting
somebody can flip.

**Status is three-valued and the three do not overlap.** ``verified`` means
evidence was validated and satisfies the contract; ``failed`` means available
evidence contradicts it; ``unavailable`` means the external system could not be
reached. Malformed, tampered, cross-commit or internally inconsistent evidence
**aborts** generation instead — those describe an honest deployment state, and
emitting a document over corrupt inputs would launder the corruption.

**Fields are constructed from an allowlist, not embedded then redacted.** Raw
``docker inspect`` objects, CLI stderr and API responses never enter the
document; each field is built individually from its source, and
``scan_for_secrets`` runs afterwards as a second, independent defence.

The one-way reference chain is deliberate (see ``deployment_release_binding``):
the release manifest is referenced here by hash and is never rewritten.
"""

from __future__ import annotations

import argparse
import datetime as _datetime
import hashlib
import json
import os
import subprocess  # nosec B404 - fixed argv, never a shell
import sys
import tempfile
from pathlib import Path
from typing import Any, Mapping, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

import containment_evidence as evidence  # noqa: E402  pylint: disable=wrong-import-position
import verify_admission_policy as admission  # noqa: E402  pylint: disable=wrong-import-position
import verify_deployment_controls as controls  # noqa: E402  pylint: disable=wrong-import-position
import verify_image_immutability as images  # noqa: E402  pylint: disable=wrong-import-position
import release_signing  # noqa: E402  pylint: disable=wrong-import-position
import verify_repository_rules as repo_rules  # noqa: E402  pylint: disable=wrong-import-position

SCHEMA_VERSION = "1.0"
CONTRACT_VERSION = "2026.08-phase1-deployment-attestation-1"

STATUS_VERIFIED = "verified"
STATUS_FAILED = "failed"
STATUS_UNAVAILABLE = "unavailable"

PROVENANCE_EXTERNAL = "externally_authenticated"
PROVENANCE_SELF = "self_asserted"

GATES = (
    "repository_rules", "image_immutability", "signature",
    "admission_policy", "network_controls", "secret_controls",
)

ROOT = Path(__file__).resolve().parents[1]
ACTION_CONTRACT_PATH = ROOT / "config" / "phase1_action_surface.yaml"
ADMISSION_POLICY_PATH = ROOT / "config" / "phase1_admission_policy.yaml"


class AttestationError(RuntimeError):
    """Evidence is malformed or inconsistent — generation aborts."""


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


def _load_json(path: Path, label: str) -> Any:
    try:
        return json.loads(Path(path).read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AttestationError(f"{label} is not readable JSON: {exc}") from exc


# ---------------------------------------------------------------------------
# Live collection
# ---------------------------------------------------------------------------


def collect_image_evidence(
    attestation: Mapping[str, Any], *, runner=None,
) -> list[dict[str, Any]]:
    """Read ``RepoDigests`` from the images the attested containers run.

    ``RepoDigests`` lives on the IMAGE, not the container, so this needs a second
    inspection. It is the only source that can say whether a declared reference
    is actually one the daemon holds — and it is a different fact from the image
    ID PR4 already records.
    """
    run = runner or _run_docker
    records = []
    for service, entry in sorted((attestation.get("services") or {}).items()):
        image_id = str(entry["image_id"])
        raw = run(["docker", "image", "inspect", image_id, "--format", "{{json .RepoDigests}}"])
        try:
            repo_digests = json.loads(raw) or []
        except json.JSONDecodeError as exc:
            raise AttestationError(
                f"{service}: RepoDigests for {image_id} is not JSON: {exc}"
            ) from exc
        records.append({
            "service": service,
            "reference": entry["image"],
            "repo_digests": [str(item) for item in repo_digests],
            "image_id": image_id,
        })
    return records


def _run_docker(argv: Sequence[str]) -> str:
    result = subprocess.run(  # nosec B603 - fixed argv, never a shell
        list(argv), capture_output=True, text=True, check=False,
        stdin=subprocess.DEVNULL,
    )
    if result.returncode != 0:
        raise AttestationError(
            f"{' '.join(argv)} failed: {result.stderr.strip()[:200]}"
        )
    return result.stdout.strip()


def collect_replicas(project: str, *, runner=None) -> dict[str, int]:
    """Count RUNNING containers per service, which is not what Compose declares."""
    run = runner or _run_docker
    raw = run([
        "docker", "ps", "--filter", f"label=com.docker.compose.project={project}",
        "--format", "{{.Label \"com.docker.compose.service\"}}",
    ])
    counts: dict[str, int] = {}
    for line in raw.splitlines():
        name = line.strip()
        if name:
            counts[name] = counts.get(name, 0) + 1
    return counts


# ---------------------------------------------------------------------------
# Construction
# ---------------------------------------------------------------------------


def _runtime_summary(attestation: Mapping[str, Any]) -> dict[str, Any]:
    """An allowlisted projection of the runtime attestation.

    Not the raw document, and emphatically not raw ``docker inspect``: only the
    fields this attestation asserts about are carried forward.
    """
    summary = {}
    for service, entry in sorted((attestation.get("services") or {}).items()):
        summary[service] = {
            "image": entry["image"],
            "image_id": entry["image_id"],
            "read_only_root": bool(entry["read_only_root"]),
            "privileged": bool(entry["privileged"]),
            "networks": sorted(entry.get("networks") or []),
            "published_ports": [
                f"{binding['host_ip']}:{binding['host_port']}"
                for binding in entry.get("published_ports") or []
            ],
            "mount_destinations": sorted(
                str(mount["destination"]) for mount in entry.get("mounts") or []
            ),
        }
    return summary


def _gate(status: str, **detail: Any) -> dict[str, Any]:
    if status not in (STATUS_VERIFIED, STATUS_FAILED, STATUS_UNAVAILABLE):
        raise AttestationError(f"unknown gate status {status!r}")
    return {"status": status, **detail}



def _verify_signatures(
    profile: str,
    image_evidence: Sequence[Mapping[str, Any]],
    legacy_receipt: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Verify the trusted release set; legacy input can only be shape-checked."""
    if legacy_receipt is not None:
        images.validate_receipt(legacy_receipt)
    if profile != images.PROFILE_PRODUCTION:
        return {
            "status": STATUS_UNAVAILABLE, "method": "sigstore",
            "detail": "local-containment images are not the signed release set",
            "findings": [], "artifacts": [],
        }
    signing_contract = release_signing.load_contract()
    release_signing.validate_overlay(signing_contract)
    return images.verify_release_signatures(
        image_evidence, signing_contract, require_complete=False,
    )
def build_attestation(  # pylint: disable=too-many-arguments,too-many-locals
    *,
    commit: str,
    repository: Mapping[str, Any],
    release_manifest: Path,
    effective_topology: Path,
    runtime_attestation: Path,
    image_evidence: Sequence[Mapping[str, Any]],
    running_replicas: Mapping[str, int] | None,
    rules_export: Path | None,
    signature_receipt: Mapping[str, Any] | None,
    operator: str,
    operator_provenance: str,
    claimed_profile: str | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Validate everything, then construct the document field by field."""
    if operator_provenance not in (PROVENANCE_EXTERNAL, PROVENANCE_SELF):
        raise AttestationError(f"unknown operator provenance {operator_provenance!r}")
    if not isinstance(operator, str) or not operator.strip():
        raise AttestationError("no operator identity was supplied")

    manifest_document = _load_json(release_manifest, "the release manifest")
    topology_document = _load_json(effective_topology, "the effective topology")
    runtime_document = _load_json(runtime_attestation, "the runtime attestation")

    # Inputs must be well-formed BEFORE anything is written.
    try:
        evidence.validate_effective_topology(topology_document)
        evidence.validate_runtime_attestation(runtime_document)
    except evidence.EvidenceError as exc:
        raise AttestationError(f"retained evidence is invalid: {exc}") from exc

    manifest_commit = str((manifest_document.get("source") or {}).get("commit", ""))
    if manifest_commit and manifest_commit != commit:
        raise AttestationError(
            f"cross-commit evidence: the release manifest was built for "
            f"{manifest_commit!r}, this attestation is for {commit!r}"
        )

    project = str(runtime_document.get("project") or "")
    if project and topology_document.get("name") and project != topology_document["name"]:
        raise AttestationError(
            f"inconsistent evidence: the runtime attestation names project "
            f"{project!r}, the topology names {topology_document['name']!r}"
        )

    action_contract_sha256 = sha256_file(ACTION_CONTRACT_PATH)
    profile = images.derive_profile(image_evidence, project=project)
    if claimed_profile and claimed_profile != profile:
        raise AttestationError(
            f"refusing a {claimed_profile!r} claim: the evidence supports "
            f"{profile!r}. A profile is derived from what was deployed, not chosen."
        )

    image_result = images.verify_images(
        image_evidence, profile=profile, project=project,
        source_commit=commit, action_contract_sha256=action_contract_sha256,
    )
    signature_result = _verify_signatures(
        profile, image_evidence, signature_receipt,
    )
    admission_result = admission.verify(
        topology_document, running_replicas=running_replicas,
    )
    controls_result = controls.verify(
        runtime_document, topology=topology_document,
        artifacts=[topology_document, runtime_document],
    )

    if rules_export is None:
        rules_result = repo_rules.evaluate(
            None, repo_rules.load_contract(),
            reason="no repository rules export was supplied",
        )
        rules_export_sha256 = None
    else:
        rules_result = repo_rules.evaluate(
            _load_json(rules_export, "the repository rules export"),
            repo_rules.load_contract(),
        )
        rules_export_sha256 = sha256_file(rules_export)

    gates = {
        "repository_rules": _gate(
            rules_result["status"], findings=rules_result["failures"],
            unavailable=rules_result["unavailable"], reason=rules_result["reason"],
        ),
        "image_immutability": _gate(
            image_result["status"], findings=image_result["findings"],
        ),
        "signature": _gate(
            signature_result["status"], method=signature_result["method"],
            detail=signature_result["detail"],
            findings=signature_result.get("findings", []),
            artifacts=signature_result.get("artifacts", []),
        ),
        "admission_policy": _gate(
            admission_result["status"], findings=admission_result["findings"],
            unavailable=admission_result["unavailable"],
        ),
        "network_controls": _gate(
            controls_result["status"], findings=controls_result["findings"],
            unavailable=controls_result["unavailable"],
        ),
        "secret_controls": _gate(
            controls_result["status"], findings=controls_result["findings"],
            unavailable=controls_result["unavailable"],
        ),
    }
    if set(gates) != set(GATES):
        raise AttestationError("the gate set does not match the declared contract")

    # `local-containment` cannot reach a verified deployment. The ceiling is
    # structural: local artifacts are not the thing production would run.
    all_verified = all(gate["status"] == STATUS_VERIFIED for gate in gates.values())
    deployment_verified = bool(all_verified and profile == images.PROFILE_PRODUCTION)

    document = {
        "schema_version": SCHEMA_VERSION,
        "contract_version": CONTRACT_VERSION,
        "repository": {
            "id": repository["id"], "full_name": repository["full_name"],
        },
        "commit": commit,
        "action_contract_sha256": action_contract_sha256,
        "admission_policy_sha256": sha256_file(ADMISSION_POLICY_PATH),
        "release_manifest_sha256": sha256_file(release_manifest),
        "effective_topology_sha256": sha256_file(effective_topology),
        "runtime_attestation_sha256": sha256_file(runtime_attestation),
        "repository_rules_export_sha256": rules_export_sha256,
        "environment": {"profile": profile, "project": project},
        "images": image_result["images"],
        "runtime": _runtime_summary(runtime_document),
        "required_checks": [
            check["name"] for check in repo_rules.load_contract()["required_status_checks"]
        ],
        "operator": {"identity": operator, "provenance": operator_provenance},
        "generated_at": generated_at or _datetime.datetime.now(
            _datetime.timezone.utc
        ).replace(microsecond=0).isoformat(),
        "gates": gates,
        "deployment_verified": deployment_verified,
    }
    # Second, independent defence. The allowlist above is the guarantee.
    evidence.scan_for_secrets(document)
    return document


def write_atomically(path: Path, document: Mapping[str, Any]) -> Path:
    """Temp file plus os.replace, so a partial attestation is never readable."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = evidence.serialize(document)
    handle, temporary = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    return path


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

REQUIRED_FIELDS = frozenset({
    "schema_version", "contract_version", "repository", "commit",
    "action_contract_sha256", "admission_policy_sha256",
    "release_manifest_sha256", "effective_topology_sha256",
    "runtime_attestation_sha256", "repository_rules_export_sha256",
    "environment", "images", "runtime", "required_checks", "operator",
    "generated_at", "gates", "deployment_verified",
})


def verify_attestation(  # pylint: disable=too-many-locals,too-many-branches
    document: Mapping[str, Any],
    *,
    artifacts: Mapping[str, Path] | None = None,
) -> list[str]:
    """Recompute every digest available from retained artifacts."""
    problems: list[str] = []
    unknown = sorted(set(document) - REQUIRED_FIELDS)
    if unknown:
        problems.append(f"unknown field(s) {unknown}")
    missing = sorted(REQUIRED_FIELDS - set(document))
    if missing:
        problems.append(f"missing field(s) {missing}")
        return problems

    if document["schema_version"] != SCHEMA_VERSION:
        problems.append(f"unsupported schema {document['schema_version']!r}")
    if document["contract_version"] != CONTRACT_VERSION:
        problems.append(f"unsupported contract {document['contract_version']!r}")

    if set(document["gates"]) != set(GATES):
        problems.append("the gate set does not match the declared contract")
    for name, gate in sorted(document["gates"].items()):
        if gate.get("status") not in (STATUS_VERIFIED, STATUS_FAILED, STATUS_UNAVAILABLE):
            problems.append(f"gate {name} has an unknown status {gate.get('status')!r}")

    profile = (document["environment"] or {}).get("profile")
    if profile not in images.PROFILES:
        problems.append(f"unknown environment profile {profile!r}")
    verdict = bool(document["deployment_verified"])
    all_verified = all(
        gate.get("status") == STATUS_VERIFIED for gate in document["gates"].values()
    )
    if verdict and not all_verified:
        problems.append("deployment_verified is true while a gate is not verified")
    if verdict and profile != images.PROFILE_PRODUCTION:
        problems.append(
            f"deployment_verified is true for the {profile!r} profile, which can "
            "never reach a verified deployment"
        )

    provenance = (document["operator"] or {}).get("provenance")
    if provenance not in (PROVENANCE_EXTERNAL, PROVENANCE_SELF):
        problems.append(f"unknown operator provenance {provenance!r}")

    # Recompute what is recomputable. Sources checked out here rather than
    # trusted from the document.
    for field, path in (
        ("action_contract_sha256", ACTION_CONTRACT_PATH),
        ("admission_policy_sha256", ADMISSION_POLICY_PATH),
    ):
        if path.is_file() and document[field] != sha256_file(path):
            problems.append(f"{field} does not match the checked-out source")

    for field, key in (
        ("release_manifest_sha256", "release_manifest"),
        ("effective_topology_sha256", "effective_topology"),
        ("runtime_attestation_sha256", "runtime_attestation"),
        ("repository_rules_export_sha256", "rules_export"),
    ):
        path = (artifacts or {}).get(key)
        if path is None:
            continue
        recomputed = sha256_file(Path(path))
        if document[field] != recomputed:
            problems.append(f"{field} does not match the retained artifact")

    try:
        evidence.scan_for_secrets(document)
    except evidence.EvidenceError as exc:
        problems.append(f"the attestation carries a forbidden field: {exc}")
    return problems


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _attest(args: argparse.Namespace) -> int:
    runtime_document = _load_json(Path(args.runtime_attestation), "the runtime attestation")
    if args.image_evidence:
        image_evidence = _load_json(Path(args.image_evidence), "the image evidence")
    else:
        image_evidence = collect_image_evidence(runtime_document)
    replicas = (
        _load_json(Path(args.replicas), "the replica evidence") if args.replicas
        else collect_replicas(str(runtime_document.get("project") or ""))
    )
    contract = repo_rules.load_contract()
    document = build_attestation(
        commit=args.commit,
        repository=contract["repository"],
        release_manifest=Path(args.release_manifest),
        effective_topology=Path(args.effective_topology),
        runtime_attestation=Path(args.runtime_attestation),
        image_evidence=image_evidence,
        running_replicas=replicas,
        rules_export=Path(args.rules_export) if args.rules_export else None,
        signature_receipt=(
            _load_json(Path(args.signature_receipt), "the signature receipt")
            if args.signature_receipt else None
        ),
        operator=args.operator,
        operator_provenance=args.operator_provenance,
        claimed_profile=args.environment,
    )
    write_atomically(Path(args.output), document)
    print(json.dumps({
        "profile": document["environment"]["profile"],
        "deployment_verified": document["deployment_verified"],
        "gates": {name: gate["status"] for name, gate in document["gates"].items()},
    }, indent=2, sort_keys=True))
    return 0 if document["deployment_verified"] else 2


def _verify(args: argparse.Namespace) -> int:
    document = _load_json(Path(args.attestation), "the attestation")
    artifacts = {
        key: Path(value) for key, value in (
            ("release_manifest", args.release_manifest),
            ("effective_topology", args.effective_topology),
            ("runtime_attestation", args.runtime_attestation),
            ("rules_export", args.rules_export),
        ) if value
    }
    problems = verify_attestation(document, artifacts=artifacts)
    if problems:
        print("attestation verification failed:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    print("attestation is internally consistent and matches its retained artifacts")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    attest = sub.add_parser("attest", help="produce a deployment attestation")
    attest.add_argument("--commit", required=True)
    attest.add_argument("--release-manifest", required=True)
    attest.add_argument("--effective-topology", required=True)
    attest.add_argument("--runtime-attestation", required=True)
    attest.add_argument("--image-evidence", help="skip live docker image inspect")
    attest.add_argument("--replicas", help="skip live docker ps")
    attest.add_argument("--rules-export")
    attest.add_argument("--signature-receipt")
    attest.add_argument("--operator", required=True)
    attest.add_argument(
        "--operator-provenance", default=PROVENANCE_SELF,
        choices=[PROVENANCE_EXTERNAL, PROVENANCE_SELF],
    )
    attest.add_argument(
        "--environment", choices=list(images.PROFILES),
        help="claimed profile; rejected when the evidence supports another",
    )
    attest.add_argument("--output", required=True)

    verify = sub.add_parser("verify", help="recompute an attestation's digests")
    verify.add_argument("--attestation", required=True)
    verify.add_argument("--release-manifest")
    verify.add_argument("--effective-topology")
    verify.add_argument("--runtime-attestation")
    verify.add_argument("--rules-export")

    args = parser.parse_args(argv)
    try:
        return _attest(args) if args.command == "attest" else _verify(args)
    except (AttestationError, evidence.EvidenceError, images.ImageEvidenceError,
            admission.AdmissionEvidenceError, controls.ControlEvidenceError) as exc:
        print(f"attestation aborted: {exc}", file=sys.stderr)
        return 3


__all__ = [
    "SCHEMA_VERSION", "CONTRACT_VERSION", "GATES", "REQUIRED_FIELDS",
    "STATUS_VERIFIED", "STATUS_FAILED", "STATUS_UNAVAILABLE",
    "PROVENANCE_EXTERNAL", "PROVENANCE_SELF", "AttestationError",
    "build_attestation", "verify_attestation", "write_atomically",
    "collect_image_evidence", "collect_replicas", "sha256_file", "sha256_bytes",
    "ACTION_CONTRACT_PATH", "ADMISSION_POLICY_PATH",
]

if __name__ == "__main__":
    raise SystemExit(main())
