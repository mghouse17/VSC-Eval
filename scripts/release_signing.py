#!/usr/bin/env python3
"""Validate the signed release set and build non-authoritative verification evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
# pylint: disable=too-many-ancestors

from pathlib import Path
from typing import Any, Mapping, Sequence

import yaml

ROOT = Path(__file__).resolve().parents[1]
CONTRACT_PATH = ROOT / "config" / "phase1_release_images.json"
OVERLAY_PATH = ROOT / "docker-compose.release-images.yml"
ARTIFACT_RE = re.compile(r"^[a-z][a-z0-9-]*$")
REFERENCE_RE = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")
REQUIRED_ARTIFACTS = frozenset({"backend", "agent", "router"})
EXPECTED_SERVICES = frozenset({
    "voscus", "voscus-provider-gateway", "voscus-git-transport",
    "voscus-reconciler", "voscus-router", "voscus-agent-sandbox",
    "voscus-production-agent",
})


class SigningContractError(RuntimeError):
    """The release-signing contract or its evidence is malformed."""


class _ComposeLoader(yaml.SafeLoader):
    """Load Compose's reset tag without applying merge semantics."""


def _reset(loader: yaml.SafeLoader, node: yaml.Node) -> object:
    return loader.construct_scalar(node)


_ComposeLoader.add_constructor("!reset", _reset)


def _json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SigningContractError(f"cannot read valid JSON from {path}: {exc}") from exc


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_contract(path: Path = CONTRACT_PATH) -> dict[str, Any]:  # pylint: disable=too-many-branches
    document = _json(path)
    if not isinstance(document, dict) or document.get("schema_version") != 1:
        raise SigningContractError("release-image contract schema_version must be 1")
    if document.get("repository") != "mghouse17/VoscusMaster":
        raise SigningContractError("release-image contract names the wrong repository")
    if document.get("release_branch") != "master":
        raise SigningContractError("release-image contract names the wrong release branch")
    signing = document.get("signing")
    if not isinstance(signing, Mapping):
        raise SigningContractError("release-image contract has no signing policy")
    if signing.get("method") != "sigstore-keyless":
        raise SigningContractError("only sigstore-keyless signing is supported")
    for field in ("issuer", "certificate_identity"):
        if not isinstance(signing.get(field), str) or not signing[field]:
            raise SigningContractError(f"signing policy has no {field}")

    images = document.get("images")
    if not isinstance(images, list) or not images:
        raise SigningContractError("release-image contract has no images")
    artifacts: set[str] = set()
    services: set[str] = set()
    references: set[str] = set()
    for entry in images:
        if not isinstance(entry, Mapping):
            raise SigningContractError("image entry is not an object")
        artifact = entry.get("artifact")
        reference = entry.get("reference")
        bound_services = entry.get("services")
        if (
            not isinstance(artifact, str)
            or not ARTIFACT_RE.fullmatch(artifact)
            or artifact in artifacts
        ):
            raise SigningContractError(f"duplicate or invalid artifact {artifact!r}")
        if not isinstance(reference, str) or not REFERENCE_RE.fullmatch(reference):
            raise SigningContractError(f"{artifact}: reference is not immutable")
        if reference in references:
            raise SigningContractError(f"duplicate image reference {reference!r}")
        if not isinstance(bound_services, list) or not bound_services:
            raise SigningContractError(f"{artifact}: services must be a non-empty list")
        if any(not isinstance(name, str) or name in services for name in bound_services):
            raise SigningContractError(f"{artifact}: invalid or duplicate service binding")
        artifacts.add(artifact)
        references.add(reference)
        services.update(bound_services)
    if artifacts != REQUIRED_ARTIFACTS:
        raise SigningContractError(f"artifact set is {sorted(artifacts)!r}")
    if services != EXPECTED_SERVICES:
        raise SigningContractError(f"service set is {sorted(services)!r}")
    return document


def validate_overlay(contract: Mapping[str, Any], path: Path = OVERLAY_PATH) -> None:
    overlay = yaml.load(path.read_text(encoding="utf-8"), Loader=_ComposeLoader)
    actual = {name: spec["image"] for name, spec in overlay["services"].items()}
    expected = {
        service: entry["reference"]
        for entry in contract["images"]
        for service in entry["services"]
    }
    if actual != expected:
        raise SigningContractError("release overlay does not match the signing contract")


def build_receipt(
    contract: Mapping[str, Any], evidence_dir: Path, *, commit: str,
    run_id: str, run_attempt: str,
) -> dict[str, Any]:
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise SigningContractError("commit is not a 40-hex SHA")
    records = []
    for entry in contract["images"]:
        path = evidence_dir / f"{entry['artifact']}.json"
        evidence = _json(path)
        if not evidence:
            raise SigningContractError(f"{path} contains no verifier output")
        records.append({
            "artifact": entry["artifact"],
            "reference": entry["reference"],
            "verification_sha256": sha256_file(path),
        })
    return {
        "schema_version": 1,
        "contract_sha256": sha256_file(CONTRACT_PATH),
        "repository": contract["repository"],
        "commit": commit,
        "run_id": str(run_id),
        "run_attempt": str(run_attempt),
        "signing": dict(contract["signing"]),
        "images": records,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("validate")
    sub.add_parser("references")
    receipt = sub.add_parser("receipt")
    receipt.add_argument("--evidence-directory", required=True)
    receipt.add_argument("--commit", required=True)
    receipt.add_argument("--run-id", required=True)
    receipt.add_argument("--run-attempt", required=True)
    receipt.add_argument("--output", required=True)
    args = parser.parse_args(argv)

    contract = load_contract()
    validate_overlay(contract)
    if args.command == "validate":
        print(json.dumps({"status": "valid", "artifacts": sorted(REQUIRED_ARTIFACTS)}))
    elif args.command == "references":
        for entry in contract["images"]:
            print(f"{entry['artifact']}\t{entry['reference']}")
    else:
        document = build_receipt(
            contract, Path(args.evidence_directory), commit=args.commit,
            run_id=args.run_id, run_attempt=args.run_attempt,
        )
        Path(args.output).write_text(
            json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
