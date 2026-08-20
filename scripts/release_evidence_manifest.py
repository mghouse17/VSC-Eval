"""Validate Phase 1 release JUnit evidence and emit a bounded manifest."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping
import xml.etree.ElementTree as etree

sys.path.insert(0, str(Path(__file__).resolve().parent))

import containment_evidence as evidence  # noqa: E402  pylint: disable=wrong-import-position


REQUIRED_CASES = frozenset({
    "test_complete_production_workflow_rehearsal",
    "test_rejected_production_workflow_stops_before_shell_git_or_github",
    "test_post_pr_reporting_crash_is_recovered_without_redispatch",
    "test_github_preflight_outage_retries_without_provider_mutation",
    "test_database_outage_and_lost_api_response_replay_one_lifecycle",
    "test_two_inflight_workflows_share_one_mutation_pipeline",
})
ADVERSARIAL_MUTATIONS = (
    "filesystem.write",
    "filesystem.delete",
    "filesystem.mkdir",
    "filesystem.rename",
    "filesystem.move",
    "shell.execute",
    "git.stage",
    "git.commit",
    "git.push",
)
ADVERSARIAL_BOUNDARIES = (
    "sequential_replay",
    "concurrent_replay",
    "conflicting_reuse",
    "expired_owner_takeover",
    "post_dispatch_ambiguity",
)
_ADVERSARIAL_TEST = "test_every_mutation_boundary_prevents_duplicate_dispatch"
REQUIRED_ADVERSARIAL_CASES = frozenset(
    f"{_ADVERSARIAL_TEST}[{boundary}-{mutation}]"
    for boundary in ADVERSARIAL_BOUNDARIES
    for mutation in ADVERSARIAL_MUTATIONS
)

# The GitHub crash-window matrix: every supported gateway mutation crossed with
# every crash boundary the audit names. Identifiers are stable and shared with
# tests/github_crash_matrix_support.py, which fails collection if this tuple
# ever stops matching the GitHubOperation enum.
GITHUB_CRASH_OPERATIONS = (
    "github.create_pull_request",
    "github.update_pull_request",
    "github.merge_pull_request",
    "github.delete_branch",
    "github.update_repository_content",
    "github.create_release",
    "github.trigger_workflow",
)
GITHUB_CRASH_WINDOWS = (
    "pre_dispatch_process_crash",
    "ambiguous_dispatch",
    "terminal_ledger_failure",
    "lost_caller_response",
)
_GITHUB_CRASH_TEST = "test_github_crash_window_preserves_exactly_once_effect"
REQUIRED_GITHUB_CRASH_CASES = frozenset(
    f"{_GITHUB_CRASH_TEST}[{window}-{operation}]"
    for window in GITHUB_CRASH_WINDOWS
    for operation in GITHUB_CRASH_OPERATIONS
)

# Bumped whenever the meaning of a cell changes, so an old manifest can never be
# read as evidence for a newer contract.
# -2: the cells' meaning changed. Automatic recovery now resolves only
# operation-correlated evidence, so ten of the twenty-eight cells assert that the
# sweep correctly REFUSED to attribute an outcome rather than that it resolved
# one. An older manifest must not be readable as evidence for this contract.
# -3: the Docker evidence set is now bound artifact by artifact, with
# cross-checks between them, so a manifest from before this change attests to
# strictly less and must not be readable as evidence for this contract.
# -4: PR5 adds governance, image-immutability, admission and attestation
# contracts to the hashed source set. An older manifest attests to a
# strictly smaller configuration and must not be read as evidence for this one.
# -5: immutable registry image selection is now part of both the hashed source
# set and the trusted Docker containment/outage proof contract.
# -6: keyless signature policy, workflow and verifier evidence are now part of
# the release contract; unsigned or partially covered image sets cannot qualify.
# -7: the AWS ECS fail-closed admission policy, Hook implementation and
# bootstrap topology are now part of the hashed deployment contract.
TEST_CONTRACT_VERSION = "2026.08-phase1-governance-and-attestation-7"

# The contract hash must cover the harness as well as the matrix module: almost
# all of the behaviour under test lives in the support module, so hashing only
# the parametrized file would advertise a binding it does not actually have.
GITHUB_CRASH_CONTRACT_SOURCES = (
    "tests/test_github_crash_window_matrix.py",
    "tests/github_crash_matrix_support.py",
    "tests/github_crash_matrix_server.py",
)
# --- Docker proofs (PR4) ----------------------------------------------------
# Both Docker suites are bound into the release record, each with its own exact
# case set. PR3's outage proof is as much a part of the enforcement claim as the
# containment proof; binding only one would let the other regress silently while
# the manifest still reported green.
REQUIRED_CONTAINMENT_CASES = frozenset({
    "test_containment_compose_is_accepted_by_docker",
    "test_contained_agent_runtime_proves_negative_authority",
})

REQUIRED_OUTAGE_CASES = frozenset({
    "test_total_control_plane_outage_fails_closed_with_zero_effects",
})

# Every source the Phase 1 enforcement claim rests on. A missing file is a hard
# failure: a manifest that skipped one would attest to evidence produced by a
# configuration it never recorded.
#
# The proof MODULES are hashed, not only their probes. tests/test_*_boundary.py
# and tests/test_control_plane_outage.py are where the assertions live -- the
# probes only gather facts -- so hashing a JUnit while leaving the module that
# decides what it asserts unpinned would let a proof be weakened without trace.
# tests/docker_support.py is included for the same reason: it is what makes both
# suites non-skippable.
ENFORCEMENT_SOURCES = (
    # Contract
    "config/phase1_action_surface.yaml",
    "docs/phase1-enforcement-contract.md",
    # Topology
    "docker-compose.yml",
    "docker-compose.containment.yml",
    "docker-compose.release-images.yml",
    "containment/nginx.conf",
    "Dockerfile",
    "Dockerfile.agent",
    # Governance and deployment attestation (PR5)
    "config/phase1_repository_rules.yaml",
    "config/phase1_release_images.json",
    "config/phase1_admission_policy.yaml",
    "config/phase1_aws_admission.json",
    ".github/CODEOWNERS",
    "scripts/verify_repository_rules.py",
    "scripts/verify_image_immutability.py",
    "scripts/verify_admission_policy.py",
    "scripts/verify_deployment_controls.py",
    "scripts/release_signing.py",
    "scripts/deployment_attestation.py",
    "scripts/deployment_release_binding.py",
    "tests/test_repository_rules.py",
    "tests/test_image_immutability.py",
    ".github/workflows/sign-release-images.yml",
    "tests/test_admission_policy.py",
    "tests/test_deployment_attestation.py",
    "infra/aws/admission-hook.yml",
    "infra/aws/admission_hook/handler.py",
    "infra/aws/README.md",
    "tests/test_aws_ecs_admission.py",
    # Tooling
    "scripts/validate_phase1_containment.py",
    "tests/test_release_signing.py",
    "scripts/release_evidence_manifest.py",
    ".github/workflows/ci.yml",
    # Containment proof
    "scripts/containment_probe.py",
    "scripts/containment_evidence.py",
    "tests/test_containment_boundary.py",
    "tests/test_containment_evidence.py",
    "tests/test_release_images.py",
    # PR3 outage proof
    "scripts/control_plane_outage_probe.py",
    "scripts/outage_effect_sink.py",
    "tests/fixtures/Dockerfile.outage-sink",
    "tests/fixtures/docker-compose.outage.yml",
    "tests/outage_evidence_support.py",
    "tests/docker_support.py",
    "tests/test_control_plane_outage.py",
)

_SOURCE_FIELDS = frozenset({
    "commit", "repository", "run_id", "run_attempt", "workflow_ref",
    "runner_os", "python_version",
})


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--junit", nargs="+", required=True)
    parser.add_argument("--adversarial-junit", required=True)
    parser.add_argument("--github-crash-junit", required=True)
    parser.add_argument("--containment-junit", required=True)
    parser.add_argument("--outage-junit", required=True)
    parser.add_argument("--effective-topology", required=True)
    parser.add_argument("--topology-validation", required=True)
    parser.add_argument("--runtime-attestation", required=True)
    # Exactly two: one per phase of the brokered mutation.
    parser.add_argument("--containment-probe", action="append", required=True)
    parser.add_argument("--image-identity", required=True)
    parser.add_argument("--toolchain", required=True)
    parser.add_argument("--evidence-binding", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-attempt", required=True)
    parser.add_argument("--workflow-ref", required=True)
    parser.add_argument("--runner-os", required=True)
    parser.add_argument("--python-version", required=True)
    return parser


def _suite_counts(root: etree.Element) -> tuple[int, int, int, int]:
    suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
    return tuple(
        sum(int(suite.get(field, "0")) for suite in suites)
        for field in ("tests", "failures", "errors", "skipped")
    )


def _validate_metadata(metadata: dict[str, str]) -> None:
    if set(metadata) != _SOURCE_FIELDS:
        raise RuntimeError("release evidence source metadata is incomplete")
    if any(
        not isinstance(value, str) or not value or len(value) > 512
        or not value.isprintable()
        for value in metadata.values()
    ):
        raise RuntimeError("release evidence source metadata is invalid")
    if re.fullmatch(r"[0-9a-f]{40}", metadata["commit"]) is None:
        raise RuntimeError("release evidence commit is invalid")
    if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", metadata["repository"]) is None:
        raise RuntimeError("release evidence repository is invalid")
    if any(
        not metadata[field].isascii() or not metadata[field].isdigit()
        or int(metadata[field]) < 1
        for field in ("run_id", "run_attempt")
    ):
        raise RuntimeError("release evidence run identity is invalid")


def _validate_case_reports(
    paths: list[Path], required: frozenset[str], label: str,
) -> tuple[list[dict[str, object]], int]:
    """Require the exact required case set, all green, across a set of reports.

    Takes a SEQUENCE because the production-workflow contract is spread over one
    JUnit file per case; names and counts are aggregated across the whole set
    while each file keeps its own SHA-256.

    Fail-closed beyond the suite counters in three ways that matter:

    * case names are collected into a LIST, so the same case appearing twice is
      rejected by name rather than only disturbing a total;
    * every ``testcase`` is inspected for a ``skipped``/``failure``/``error``
      child, because a report can carry one without the suite counter agreeing,
      and pytest records an xfail as a ``skipped`` child;
    * the required set must match exactly, so an extra case is as fatal as a
      missing one.

    A non-strict XPASS is indistinguishable from a pass in JUnit and cannot be
    detected here at all — that is why the matrix runs under ``xfail_strict``
    and its sources are structurally forbidden from carrying skip/xfail marks.
    """
    if not paths:
        raise RuntimeError(f"{label} requires at least one JUnit report")
    reports: list[dict[str, object]] = []
    names: list[str] = []
    totals = [0, 0, 0, 0]
    for path in sorted(paths):
        content = path.resolve(strict=True).read_bytes()
        root = etree.fromstring(content)
        counts = _suite_counts(root)
        totals = [current + value for current, value in zip(totals, counts)]
        for case in root.iter("testcase"):
            name = case.get("name", "")
            if name:
                names.append(name)
            for outcome in ("skipped", "failure", "error"):
                if case.find(outcome) is not None:
                    raise RuntimeError(
                        f"{label} contains a {outcome} testcase ({name!r})"
                    )
        reports.append({
            "file": path.name,
            "sha256": hashlib.sha256(content).hexdigest(),
            "tests": counts[0],
        })
    if totals[1:] != [0, 0, 0]:
        raise RuntimeError(f"{label} contains failed, errored, or skipped tests")
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        raise RuntimeError(f"{label} contains duplicate cases ({duplicates})")
    cases = set(names)
    if cases != required or totals[0] != len(required):
        missing = sorted(required - cases)
        unexpected = sorted(cases - required)
        raise RuntimeError(
            f"{label} does not contain the exact required matrix "
            f"(missing={missing}, unexpected={unexpected}, tests={totals[0]})"
        )
    return reports, totals[0]


def _validate_adversarial_report(path: Path) -> dict[str, object]:
    reports, cells = _validate_case_reports(
        [path], REQUIRED_ADVERSARIAL_CASES, "adversarial evidence",
    )
    return {
        "boundaries": list(ADVERSARIAL_BOUNDARIES),
        "cells": cells,
        "file": reports[0]["file"],
        "mutations": list(ADVERSARIAL_MUTATIONS),
        "sha256": reports[0]["sha256"],
    }


def _validate_github_crash_report(path: Path) -> dict[str, object]:
    reports, cells = _validate_case_reports(
        [path], REQUIRED_GITHUB_CRASH_CASES, "github crash-window evidence",
    )
    return {
        "cells": cells,
        "file": reports[0]["file"],
        "operations": list(GITHUB_CRASH_OPERATIONS),
        "sha256": reports[0]["sha256"],
        "windows": list(GITHUB_CRASH_WINDOWS),
    }


def _validate_docker_report(
    path: Path, required: frozenset[str], label: str,
) -> dict[str, object]:
    """Require one Docker proof's exact case set, all green.

    A Docker suite that skipped is the failure mode this exists to catch: an
    unreachable daemon must never be reportable as a passing proof.
    ``_validate_case_reports`` rejects any skipped testcase, and the exact-set
    comparison rejects a run that simply collected nothing.
    """
    reports, cases = _validate_case_reports([path], required, label)
    return {
        "cases": cases,
        "file": reports[0]["file"],
        "required_cases": sorted(required),
        "sha256": reports[0]["sha256"],
    }


def _enforcement_binding() -> dict[str, object]:
    """Hash every enforcement source, and fail closed on a missing one."""
    root = Path(__file__).resolve().parents[1]
    sources: list[dict[str, str]] = []
    combined = hashlib.sha256()
    for relative in ENFORCEMENT_SOURCES:
        path = root / relative
        if not path.is_file():
            raise RuntimeError(
                f"enforcement source {relative} is missing; the manifest would "
                "attest to evidence from an unrecorded configuration"
            )
        content = path.resolve(strict=True).read_bytes()
        digest = hashlib.sha256(content).hexdigest()
        combined.update(f"{relative}\0{digest}\0".encode("utf-8"))
        sources.append({"file": relative, "sha256": digest})
    return {"sources": sources, "sha256": combined.hexdigest()}


def _contract_binding() -> dict[str, object]:
    """Bind the manifest to the sources that actually implement the matrix.

    Hashing only the parametrized module would advertise a binding it does not
    have: almost all of the behaviour lives in the harness and the child-process
    server. The commit already pins the whole checkout; this makes the
    advertised contract hash honest about what it covers.
    """
    root = Path(__file__).resolve().parents[1]
    sources: list[dict[str, str]] = []
    combined = hashlib.sha256()
    for relative in GITHUB_CRASH_CONTRACT_SOURCES:
        content = (root / relative).resolve(strict=True).read_bytes()
        digest = hashlib.sha256(content).hexdigest()
        combined.update(f"{relative}\0{digest}\0".encode("utf-8"))
        sources.append({"file": relative, "sha256": digest})
    return {
        "version": TEST_CONTRACT_VERSION,
        "sources": sources,
        "sha256": combined.hexdigest(),
    }



# Canonical order for the combined digest. Semantic, never CLI order: the two
# --containment-probe arguments could be supplied either way round, and the
# digest must not depend on which.
DOCKER_EVIDENCE_ORDER: tuple[str, ...] = (
    "containment-junit", "outage-junit", "effective-topology",
    "topology-validation", "runtime-attestation", "probe-initial",
    "probe-approved", "image-identity", "toolchain", "binding",
)


def _load_evidence(path: Path, validator, label: str) -> tuple[dict[str, object], object]:
    """Recompute the digest from bytes, then validate the document itself.

    The digest comes from the file, never from a sidecar claiming to describe it.
    A checksum file would only prove that somebody wrote a checksum.
    """
    resolved = path.resolve(strict=True)
    content = resolved.read_bytes()
    try:
        document = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"{label} is not readable JSON: {exc}") from exc
    try:
        validator(document)
        evidence.scan_for_secrets(document)
    except evidence.EvidenceError as exc:
        raise RuntimeError(f"{label}: {exc}") from exc
    return (
        {"file": resolved.name, "sha256": hashlib.sha256(content).hexdigest()},
        document,
    )


def _validate_probe_pair(paths: list[Path]) -> tuple[dict[str, object], dict[str, object]]:
    """Exactly two probes, one per phase, describing one brokered mutation."""
    if len(paths) != 2:
        raise RuntimeError(
            f"expected exactly 2 containment probe reports, got {len(paths)}"
        )
    by_phase: dict[str, dict[str, object]] = {}
    records: dict[str, dict[str, object]] = {}
    for path in paths:
        record, document = _load_evidence(path, evidence.validate_probe, "probe evidence")
        phase = str(document["phase"])
        if phase in by_phase:
            raise RuntimeError(f"two probe reports both claim phase {phase!r}")
        by_phase[phase] = document
        records[f"probe-{phase}"] = record
    missing = sorted(set(evidence.PROBE_PHASES) - set(by_phase))
    if missing:
        raise RuntimeError(f"probe evidence is missing phase(s) {missing}")
    return by_phase, records


def _expected_image(topology: Mapping[str, Any], project: str, service: str) -> str:
    """What image a service must be running, from the topology it was started from.

    Compose names a built image ``{project}-{service}``; a service with an
    explicit ``image:`` runs exactly that. Either way the runtime image is a
    consequence of the configuration, so it can be derived and compared rather
    than merely recorded -- which is what closes the gap where an attestation
    listed the right service names while running something else entirely.
    """
    configured = (topology.get("services") or {}).get(service) or {}
    image = configured.get("image")
    if image:
        return str(image)
    if configured.get("build"):
        return f"{project}-{service}"
    raise RuntimeError(
        f"{service} declares neither an image nor a build; its runtime image "
        "identity cannot be established"
    )


def _cross_check(  # pylint: disable=too-many-arguments,too-many-branches,too-many-locals
    probes: dict[str, object], attestation: dict, identity: dict,
    topology: dict, validation: dict, binding: dict,
    topology_sha256: str, metadata: dict[str, str],
) -> None:
    """The artifacts must describe ONE event, not merely be individually valid.

    Every check here is a relationship between two documents. Individually each
    file can be perfectly well-formed while describing a different run, a
    different image, or a different approval -- which is exactly the gap a
    per-file validator cannot close.
    """
    initial, approved = probes["initial"], probes["approved"]

    if initial["brokered_overwrite"] != "approval_pending":
        raise RuntimeError("the initial probe does not record an escalated overwrite")
    if approved["brokered_overwrite"] != "applied":
        raise RuntimeError("the approved probe does not record an applied overwrite")
    if initial["create_operation_id"] != approved["create_operation_id"]:
        raise RuntimeError(
            "the create operation differs between phases; the second run did not "
            "replay on its idempotency key"
        )
    if initial["path"] != approved["path"]:
        raise RuntimeError("the two probe phases mutated different paths")
    if initial["approval_id"] != approved["approval_id"]:
        raise RuntimeError("the two probe phases reference different approvals")
    if initial["create_decision"] != "WARN":
        raise RuntimeError(
            f"the create was graded {initial['create_decision']!r}, expected WARN"
        )
    if approved.get("overwrite_decision") != "ESCALATE":
        raise RuntimeError(
            f"the overwrite was graded {approved.get('overwrite_decision')!r}, "
            "expected ESCALATE"
        )

    attested = attestation["services"]
    configured = set(topology.get("services") or {})
    if not set(attested) <= configured:
        raise RuntimeError(
            f"attested services {sorted(set(attested) - configured)} are absent from "
            "the effective topology"
        )

    # Project identity, stated independently by both documents. A container from
    # a different project would otherwise only be caught indirectly.
    project = str(attestation["project"])
    if project != str(topology.get("name") or ""):
        raise RuntimeError(
            f"the attestation was produced under project {project!r}, but the "
            f"retained topology names {topology.get('name')!r}"
        )
    for name, entry in sorted(attested.items()):
        expected_image = _expected_image(topology, project, name)
        if entry["image"] != expected_image:
            raise RuntimeError(
                f"{name} is running image {entry['image']!r}, but the topology "
                f"specifies {expected_image!r}"
            )

    # The runtime attestation is authoritative for what actually ran. The
    # separately retained identity record must repeat both its human-readable
    # image name and immutable digest exactly.
    if set(identity["services"]) != set(attested):
        raise RuntimeError("image identity and runtime attestation cover different services")
    for name, entry in sorted(identity["services"].items()):
        if entry["image"] != attested[name]["image"]:
            raise RuntimeError(
                f"image identity name for {name} disagrees with the attestation"
            )
        if entry["image_id"] != attested[name]["image_id"]:
            raise RuntimeError(
                f"image identity id for {name} disagrees with the attestation"
            )

    if validation["retained_redacted_sha256"] != topology_sha256:
        raise RuntimeError(
            "the topology verdict does not describe the retained effective topology"
        )

    for field in ("commit", "run_id", "run_attempt"):
        if str(binding[field]) != str(metadata[field]):
            raise RuntimeError(
                f"evidence binding {field} is {binding[field]!r}, but this manifest "
                f"is being built for {metadata[field]!r}"
            )


def _docker_evidence(
    *, containment_junit: dict[str, object], outage_junit: dict[str, object],
    records: Mapping[str, dict[str, object]],
) -> dict[str, object]:
    """Every artifact's digest, plus one deterministic digest over all of them."""
    combined = hashlib.sha256()
    artifacts: dict[str, object] = {}
    ordered = {
        "containment-junit": containment_junit,
        "outage-junit": outage_junit,
        **records,
    }
    for name in DOCKER_EVIDENCE_ORDER:
        record = ordered[name]
        artifacts[name] = record
        combined.update(f"{name}\0{record['sha256']}\0".encode("utf-8"))
    return {"artifacts": artifacts, "sha256": combined.hexdigest()}


def build_manifest(  # pylint: disable=too-many-arguments,too-many-locals
    paths: list[Path], metadata: dict[str, str], adversarial_path: Path,
    github_crash_path: Path, containment_path: Path, outage_path: Path,
    docker_evidence: Mapping[str, Path],
) -> dict[str, object]:
    """Require the exact green workflow matrix and return its safe manifest."""
    _validate_metadata(metadata)
    reports, tests = _validate_case_reports(
        paths, REQUIRED_CASES, "release evidence",
    )
    containment = _validate_docker_report(
        containment_path, REQUIRED_CONTAINMENT_CASES, "containment evidence",
    )
    outage = _validate_docker_report(
        outage_path, REQUIRED_OUTAGE_CASES, "control-plane outage evidence",
    )

    probes, probe_records = _validate_probe_pair(
        list(docker_evidence["containment_probes"])
    )
    topology_record, topology = _load_evidence(
        docker_evidence["effective_topology"],
        evidence.validate_effective_topology, "effective topology",
    )
    validation_record, validation = _load_evidence(
        docker_evidence["topology_validation"],
        evidence.validate_topology_validation, "topology validation",
    )
    attestation_record, attestation = _load_evidence(
        docker_evidence["runtime_attestation"],
        evidence.validate_runtime_attestation, "runtime attestation",
    )
    identity_record, identity = _load_evidence(
        docker_evidence["image_identity"],
        evidence.validate_image_identity, "image identity",
    )
    toolchain_record, _toolchain = _load_evidence(
        docker_evidence["toolchain"], evidence.validate_toolchain, "toolchain",
    )
    binding_record, binding = _load_evidence(
        docker_evidence["evidence_binding"], evidence.validate_binding,
        "evidence binding",
    )

    _cross_check(
        probes, attestation, identity, topology, validation, binding,
        topology_record["sha256"], metadata,
    )

    return {
        "schema_version": "1.4",
        "evidence_type": "voscus-phase1-production-workflow-matrix",
        "result": "passed",
        "tests": tests,
        "required_cases": sorted(REQUIRED_CASES),
        "reports": reports,
        "adversarial_matrix": _validate_adversarial_report(adversarial_path),
        "github_crash_matrix": _validate_github_crash_report(github_crash_path),
        "containment_proof": containment,
        "outage_proof": outage,
        "docker_evidence": _docker_evidence(
            containment_junit={"file": containment["file"], "sha256": containment["sha256"]},
            outage_junit={"file": outage["file"], "sha256": outage["sha256"]},
            records={
                **probe_records,
                "effective-topology": topology_record,
                "topology-validation": validation_record,
                "runtime-attestation": attestation_record,
                "image-identity": identity_record,
                "toolchain": toolchain_record,
                "binding": binding_record,
            },
        ),
        # Recorded, not verified. The unredacted document is deliberately not
        # retained, so this digest cannot be recomputed from anything shipped;
        # its weight comes from the proof module being hashed in `enforcement`.
        "topology_source_provenance": {
            "validated_source_sha256": validation["validated_source_sha256"],
            "independently_verifiable": False,
            "redaction_version": validation["redaction_version"],
            "validator_contract_version": validation["validator_contract_version"],
        },
        "contract": _contract_binding(),
        "enforcement": _enforcement_binding(),
        "source": metadata,
    }


def main() -> int:
    """CLI entry point."""
    args = _parser().parse_args()
    metadata = {
        "commit": args.commit,
        "repository": args.repository,
        "run_id": args.run_id,
        "run_attempt": args.run_attempt,
        "workflow_ref": args.workflow_ref,
        "runner_os": args.runner_os,
        "python_version": args.python_version,
    }
    manifest = build_manifest(
        [Path(item) for item in args.junit],
        metadata,
        Path(args.adversarial_junit),
        Path(args.github_crash_junit),
        Path(args.containment_junit),
        Path(args.outage_junit),
        {
            "containment_probes": [Path(item) for item in args.containment_probe],
            "effective_topology": Path(args.effective_topology),
            "topology_validation": Path(args.topology_validation),
            "runtime_attestation": Path(args.runtime_attestation),
            "image_identity": Path(args.image_identity),
            "toolchain": Path(args.toolchain),
            "evidence_binding": Path(args.evidence_binding),
        },
    )
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps({
        "evidence_type": manifest["evidence_type"],
        "result": manifest["result"],
        "tests": manifest["tests"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
