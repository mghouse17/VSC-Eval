#!/usr/bin/env python3
"""Bind the release manifest and the deployment attestation, without a cycle.

An earlier design had the attestation carry the manifest's hash while the
manifest carried the attestation's. That is unsatisfiable: hashing either
document changes the other. The layers are therefore strictly one-way, and this
module produces the third:

    release-evidence-manifest.json   (repository-level; NEVER rewritten)
            v  referenced by hash
    deployment-attestation.json      (deployment-level)
            v  both referenced by hash
    deployment-release-binding.json  (this document; may be signed)

**A binding produced without a deployment attestation is a
``repository-readiness`` binding and says so in its own ``binding_type`` field.**
It is not the final Phase 1 release record and cannot be mistaken for one:
``binding_type: phase1-release`` requires a ``production``-profile attestation
whose every gate is verified. ``deployment_verified`` is always present and
explicitly ``false`` in the readiness case, so an absent attestation can never
read as an unverified-but-fine one.
"""

from __future__ import annotations

import argparse
import datetime as _datetime
import json
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

import deployment_attestation as attestation_module  # noqa: E402  pylint: disable=wrong-import-position
import verify_image_immutability as images  # noqa: E402  pylint: disable=wrong-import-position

SCHEMA_VERSION = "1.0"
BINDING_READINESS = "repository-readiness"
BINDING_RELEASE = "phase1-release"
BINDING_TYPES = (BINDING_READINESS, BINDING_RELEASE)

REQUIRED_FIELDS = frozenset({
    "schema_version", "binding_type", "commit", "repository",
    "release_manifest_sha256", "deployment_attestation_sha256",
    "environment_profile", "deployment_verified", "reason",
    "gates", "generated_at",
})


class BindingError(RuntimeError):
    """The binding inputs are malformed or inconsistent — abort."""


def _load(path: Path, label: str) -> Any:
    try:
        return json.loads(Path(path).read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BindingError(f"{label} is not readable JSON: {exc}") from exc


def build_binding(
    *,
    release_manifest: Path,
    deployment_attestation: Path | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Produce the third-layer document over one or both upstream layers."""
    manifest = _load(release_manifest, "the release manifest")
    source = manifest.get("source") or {}
    commit = str(source.get("commit") or "")
    if not commit:
        raise BindingError("the release manifest carries no commit")

    document: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "commit": commit,
        "repository": str(source.get("repository") or ""),
        "release_manifest_sha256": attestation_module.sha256_file(release_manifest),
        "generated_at": generated_at or _datetime.datetime.now(
            _datetime.timezone.utc
        ).replace(microsecond=0).isoformat(),
    }

    if deployment_attestation is None:
        document.update({
            "binding_type": BINDING_READINESS,
            "deployment_attestation_sha256": None,
            "environment_profile": None,
            # Present and false, never omitted: an absent attestation must not
            # be readable as "verified" or as "not applicable".
            "deployment_verified": False,
            "reason": "no deployment attestation was supplied",
            "gates": {},
        })
        return document

    attested = _load(deployment_attestation, "the deployment attestation")
    problems = attestation_module.verify_attestation(attested)
    if problems:
        raise BindingError(
            "the deployment attestation is not internally consistent: "
            + "; ".join(problems)
        )
    if str(attested["commit"]) != commit:
        raise BindingError(
            f"cross-commit binding: the manifest is for {commit!r} and the "
            f"attestation for {attested['commit']!r}"
        )
    if attested["release_manifest_sha256"] != document["release_manifest_sha256"]:
        raise BindingError(
            "the attestation references a different release manifest than the one "
            "being bound"
        )

    profile = attested["environment"]["profile"]
    verified = bool(attested["deployment_verified"])
    gates = {name: gate["status"] for name, gate in attested["gates"].items()}

    if verified and profile == images.PROFILE_PRODUCTION:
        binding_type, reason = BINDING_RELEASE, None
    else:
        binding_type = BINDING_READINESS
        unverified = sorted(
            name for name, status in gates.items()
            if status != attestation_module.STATUS_VERIFIED
        )
        reason = (
            f"the {profile} profile can never reach a verified deployment"
            if profile != images.PROFILE_PRODUCTION
            else f"these gates are not verified: {unverified}"
        )

    document.update({
        "binding_type": binding_type,
        "deployment_attestation_sha256": attestation_module.sha256_file(
            deployment_attestation
        ),
        "environment_profile": profile,
        "deployment_verified": verified and profile == images.PROFILE_PRODUCTION,
        "reason": reason,
        "gates": gates,
    })
    return document


def verify_binding(  # pylint: disable=too-many-branches
    document: Mapping[str, Any], *, artifacts: Mapping[str, Path] | None = None,
) -> list[str]:
    """Recompute every digest available, and refuse an over-claimed type."""
    problems: list[str] = []
    unknown = sorted(set(document) - REQUIRED_FIELDS)
    if unknown:
        problems.append(f"unknown field(s) {unknown}")
    missing = sorted(REQUIRED_FIELDS - set(document))
    if missing:
        problems.append(f"missing field(s) {missing}")
        return problems

    if document["binding_type"] not in BINDING_TYPES:
        problems.append(f"unknown binding_type {document['binding_type']!r}")
    if document["schema_version"] != SCHEMA_VERSION:
        problems.append(f"unsupported schema {document['schema_version']!r}")

    verified = bool(document["deployment_verified"])
    if document["binding_type"] == BINDING_RELEASE:
        if not verified:
            problems.append("a phase1-release binding must be deployment-verified")
        if document["environment_profile"] != images.PROFILE_PRODUCTION:
            problems.append(
                "a phase1-release binding requires the production profile, not "
                f"{document['environment_profile']!r}"
            )
        if document["deployment_attestation_sha256"] is None:
            problems.append("a phase1-release binding requires a deployment attestation")
    if document["binding_type"] == BINDING_READINESS and verified:
        problems.append("a repository-readiness binding cannot be deployment-verified")
    if verified and any(
        status != attestation_module.STATUS_VERIFIED
        for status in (document["gates"] or {}).values()
    ):
        problems.append("deployment_verified is true while a gate is not verified")

    for field, key in (
        ("release_manifest_sha256", "release_manifest"),
        ("deployment_attestation_sha256", "deployment_attestation"),
    ):
        path = (artifacts or {}).get(key)
        if path is None or document[field] is None:
            continue
        if document[field] != attestation_module.sha256_file(Path(path)):
            problems.append(f"{field} does not match the retained artifact")
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    bind = sub.add_parser("bind", help="produce the binding document")
    bind.add_argument("--release-manifest", required=True)
    bind.add_argument("--deployment-attestation")
    bind.add_argument("--output", required=True)

    check = sub.add_parser("verify", help="verify a binding document")
    check.add_argument("--binding", required=True)
    check.add_argument("--release-manifest")
    check.add_argument("--deployment-attestation")

    args = parser.parse_args(argv)
    try:
        if args.command == "bind":
            document = build_binding(
                release_manifest=Path(args.release_manifest),
                deployment_attestation=(
                    Path(args.deployment_attestation)
                    if args.deployment_attestation else None
                ),
            )
            attestation_module.write_atomically(Path(args.output), document)
            print(json.dumps({
                "binding_type": document["binding_type"],
                "deployment_verified": document["deployment_verified"],
                "reason": document["reason"],
            }, indent=2, sort_keys=True))
            return 0 if document["deployment_verified"] else 2

        problems = verify_binding(
            _load(Path(args.binding), "the binding"),
            artifacts={
                key: Path(value) for key, value in (
                    ("release_manifest", args.release_manifest),
                    ("deployment_attestation", args.deployment_attestation),
                ) if value
            },
        )
        if problems:
            print("binding verification failed:", file=sys.stderr)
            for problem in problems:
                print(f"  - {problem}", file=sys.stderr)
            return 1
        print("binding is internally consistent and matches its retained artifacts")
        return 0
    except BindingError as exc:
        print(f"binding aborted: {exc}", file=sys.stderr)
        return 3


__all__ = [
    "SCHEMA_VERSION", "BINDING_READINESS", "BINDING_RELEASE", "BINDING_TYPES",
    "REQUIRED_FIELDS", "BindingError", "build_binding", "verify_binding",
]

if __name__ == "__main__":
    raise SystemExit(main())
