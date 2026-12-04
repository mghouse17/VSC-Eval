"""Release-runner evidence manifest and CI contract regressions."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest
import yaml

from scripts.release_evidence_manifest import (
    ENFORCEMENT_SOURCES,
    ADVERSARIAL_BOUNDARIES,
    ADVERSARIAL_MUTATIONS,
    GITHUB_CRASH_CONTRACT_SOURCES,
    GITHUB_CRASH_OPERATIONS,
    GITHUB_CRASH_WINDOWS,
    REQUIRED_ADVERSARIAL_CASES,
    REQUIRED_CASES,
    REQUIRED_CONTAINMENT_CASES,
    REQUIRED_GITHUB_CRASH_CASES,
    REQUIRED_OUTAGE_CASES,
    TEST_CONTRACT_VERSION,
    DOCKER_EVIDENCE_ORDER,
    _parser,
    build_manifest,
    main,
)


ROOT = Path(__file__).resolve().parents[1]


def _report(path: Path, case: str, *, failure: bool = False) -> Path:
    failed = '<failure message="failed" />' if failure else ""
    path.write_text(
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<testsuites><testsuite tests="1" failures="{int(failure)}" '
        f'errors="0" skipped="0"><testcase name="{case}">{failed}'
        '</testcase></testsuite></testsuites>',
        encoding="utf-8",
    )
    return path


def _reports(tmp_path: Path) -> list[Path]:
    return [
        _report(tmp_path / f"{index:02d}.xml", case)
        for index, case in enumerate(sorted(REQUIRED_CASES), start=1)
    ]


def _metadata() -> dict[str, str]:
    return {
        "commit": "a" * 40,
        "repository": "owner/repository",
        "run_id": "123",
        "run_attempt": "1",
        "workflow_ref": "owner/repository/.github/workflows/ci.yml@refs/heads/main",
        "runner_os": "Linux",
        "python_version": "3.12",
    }


def _case_report(path: Path, cases: list[str], *, body: str = "") -> Path:
    testcases = "".join(f'<testcase name="{case}">{body}</testcase>' for case in cases)
    path.write_text(
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<testsuites><testsuite tests="{len(cases)}" failures="0" '
        f'errors="0" skipped="0">{testcases}</testsuite></testsuites>',
        encoding="utf-8",
    )
    return path


def _adversarial_report(path: Path, *, missing: bool = False) -> Path:
    cases = sorted(REQUIRED_ADVERSARIAL_CASES)
    if missing:
        cases.pop()
    return _case_report(path, cases)


def _crash_report(
    path: Path, *, missing: bool = False, duplicate: bool = False,
    xfail: bool = False, unexpected: bool = False,
) -> Path:
    cases = sorted(REQUIRED_GITHUB_CRASH_CASES)
    if missing:
        cases.pop()
    if duplicate:
        cases.append(cases[0])
    if unexpected:
        cases.append("test_github_crash_window_preserves_exactly_once_effect[extra]")
    body = '<skipped type="pytest.xfail" message="expected" />' if xfail else ""
    return _case_report(path, cases, body=body)




# ---------------------------------------------------------------------------
# The bound Docker evidence set (PR4 follow-up)
# ---------------------------------------------------------------------------

sys.path.insert(0, str(ROOT / "scripts"))
import containment_evidence as evidence  # noqa: E402

from tests.test_containment_evidence import (  # noqa: E402
    attestation as _attestation,
    conforming_topology as _topology,
)

ATTESTED = sorted(evidence.ATTESTED_SERVICES)


def _probe(phase: str) -> dict:
    report = {
        "brokered_create": "applied", "create_decision": "WARN",
        "create_operation_id": "op_create", "path": "proof.txt",
        "approval_id": "approval-1",
        "brokered_overwrite": (
            "approval_pending" if phase == "initial" else "applied"
        ),
    }
    if phase == "approved":
        report["overwrite_decision"] = "ESCALATE"
        report["overwrite_operation_id"] = "op_overwrite"
    return evidence.build_probe_evidence(report, phase)


def docker_evidence(tmp_path: Path, **damage) -> dict:
    """A complete, mutually consistent Docker evidence set on disk."""
    directory = tmp_path / "docker-evidence"
    directory.mkdir(parents=True, exist_ok=True)
    attestation = _attestation()

    documents = {
        "probe-initial.json": _probe("initial"),
        "probe-approved.json": _probe("approved"),
        "runtime-attestation.json": attestation,
        "image-identity.json": evidence.build_image_identity(attestation),
        "effective-topology.json": _topology(),
        "toolchain.json": {"docker": {"client_version": "1", "server_version": "1"},
                           "compose": {"version": "v2"}},
        "binding.json": evidence.record_binding(
            commit="a" * 40, run_id="123", run_attempt="1",
        ),
    }
    documents.update(damage.pop("documents", {}))

    for name, document in documents.items():
        (directory / name).write_bytes(evidence.serialize(document))

    topology_sha = hashlib.sha256(
        (directory / "effective-topology.json").read_bytes()
    ).hexdigest()
    validation = {
        "conforming": True, "findings": [],
        "validated_source_sha256": "c" * 64,
        "retained_redacted_sha256": topology_sha,
        "redaction_version": evidence.REDACTION_VERSION,
        "validator_contract_version": evidence.VALIDATOR_CONTRACT_VERSION,
    }
    validation.update(damage.pop("validation", {}))
    (directory / "topology-validation.json").write_bytes(evidence.serialize(validation))

    bundle = {
        "containment_probes": [
            directory / "probe-initial.json", directory / "probe-approved.json",
        ],
        "effective_topology": directory / "effective-topology.json",
        "topology_validation": directory / "topology-validation.json",
        "runtime_attestation": directory / "runtime-attestation.json",
        "image_identity": directory / "image-identity.json",
        "toolchain": directory / "toolchain.json",
        "evidence_binding": directory / "binding.json",
    }
    bundle.update(damage)
    return bundle



# Derived from the parser itself, so a newly required artifact cannot be added
# without every call site -- tests and CI alike -- being forced to supply it.
DOCKER_CLI_FLAGS = {
    "containment_probes": "--containment-probe",
    "effective_topology": "--effective-topology",
    "topology_validation": "--topology-validation",
    "runtime_attestation": "--runtime-attestation",
    "image_identity": "--image-identity",
    "toolchain": "--toolchain",
    "evidence_binding": "--evidence-binding",
}


def _docker_cli_arguments(bundle: dict) -> list[str]:
    argv: list[str] = []
    for key, flag in DOCKER_CLI_FLAGS.items():
        value = bundle[key]
        for path in (value if isinstance(value, list) else [value]):
            argv += [flag, str(path)]
    return argv


def _build(tmp_path: Path, **overrides):
    """build_manifest over a complete, green evidence set.

    Defaults are built lazily. Building them eagerly would rewrite the very file
    a caller had just written a deliberately broken version of, and every
    fail-closed test would silently pass against good evidence.
    """
    paths = overrides.get("paths") or _reports(tmp_path)
    metadata = overrides.get("metadata") or _metadata()
    adversarial = overrides.get("adversarial_path") or _adversarial_report(
        tmp_path / "adversarial.xml"
    )
    crash = overrides.get("github_crash_path") or _crash_report(
        tmp_path / "github-crash.xml"
    )
    containment = overrides.get("containment_path") or _case_report(
        tmp_path / "containment.xml", sorted(REQUIRED_CONTAINMENT_CASES)
    )
    outage = overrides.get("outage_path") or _case_report(
        tmp_path / "outage.xml", sorted(REQUIRED_OUTAGE_CASES)
    )
    docker = overrides.get("docker_evidence") or docker_evidence(tmp_path)
    return build_manifest(
        paths, metadata, adversarial, crash, containment, outage, docker,
    )


def test_manifest_binds_exact_green_matrix_and_report_hashes(tmp_path):
    manifest = _build(tmp_path)

    assert manifest["result"] == "passed"
    assert manifest["schema_version"] == "1.4"
    assert manifest["tests"] == 6
    assert manifest["required_cases"] == sorted(REQUIRED_CASES)
    assert all(len(item["sha256"]) == 64 for item in manifest["reports"])
    assert manifest["adversarial_matrix"]["cells"] == 45
    assert manifest["adversarial_matrix"]["mutations"] == list(
        ADVERSARIAL_MUTATIONS
    )
    assert manifest["adversarial_matrix"]["boundaries"] == list(
        ADVERSARIAL_BOUNDARIES
    )


def test_manifest_binds_the_complete_github_crash_window_matrix(tmp_path):
    matrix = _build(tmp_path)["github_crash_matrix"]

    assert matrix["cells"] == 28
    assert matrix["operations"] == list(GITHUB_CRASH_OPERATIONS)
    assert matrix["windows"] == list(GITHUB_CRASH_WINDOWS)
    assert len(matrix["sha256"]) == 64
    assert len(GITHUB_CRASH_OPERATIONS) * len(GITHUB_CRASH_WINDOWS) == 28


def test_manifest_binds_the_matrix_and_its_harness_to_a_contract_version(tmp_path):
    """Hashing only the parametrized module would bind almost no behaviour."""
    contract = _build(tmp_path)["contract"]

    assert contract["version"] == TEST_CONTRACT_VERSION
    assert [item["file"] for item in contract["sources"]] == list(
        GITHUB_CRASH_CONTRACT_SOURCES
    )
    assert "tests/github_crash_matrix_support.py" in GITHUB_CRASH_CONTRACT_SOURCES
    assert all(len(item["sha256"]) == 64 for item in contract["sources"])
    assert len(contract["sha256"]) == 64


@pytest.mark.parametrize("kind", ["missing", "failed", "unexpected"])
def test_manifest_refuses_incomplete_or_non_green_evidence(tmp_path, kind):
    reports = _reports(tmp_path)
    if kind == "missing":
        reports.pop()
    elif kind == "failed":
        reports[-1] = _report(
            reports[-1], sorted(REQUIRED_CASES)[-1], failure=True,
        )
    else:
        reports[-1] = _report(reports[-1], "test_untrusted_extra_case")

    with pytest.raises(RuntimeError, match="release evidence"):
        _build(tmp_path, paths=reports)


def test_manifest_refuses_incomplete_adversarial_matrix(tmp_path):
    with pytest.raises(RuntimeError, match="adversarial evidence"):
        _build(
            tmp_path,
            adversarial_path=_adversarial_report(
                tmp_path / "adversarial.xml", missing=True,
            ),
        )


@pytest.mark.parametrize("kind", ["missing", "duplicate", "xfail", "unexpected"])
def test_manifest_refuses_an_incomplete_github_crash_matrix(tmp_path, kind):
    """Missing, duplicated, xfailed, and extra cells all fail closed."""
    with pytest.raises(RuntimeError, match="github crash-window evidence"):
        _build(
            tmp_path,
            github_crash_path=_crash_report(
                tmp_path / "github-crash.xml", **{kind: True},
            ),
        )


def test_manifest_refuses_a_duplicated_case_in_the_production_matrix(tmp_path):
    """A duplicate is caught by name, not merely by disturbing a total."""
    reports = _reports(tmp_path)
    duplicated = _report(
        tmp_path / "duplicate.xml", sorted(REQUIRED_CASES)[0],
    )
    with pytest.raises(RuntimeError, match="duplicate cases"):
        _build(tmp_path, paths=[*reports, duplicated])


def test_manifest_refuses_unbound_source_identity(tmp_path):
    metadata = _metadata()
    metadata["commit"] = "not-a-commit"
    with pytest.raises(RuntimeError, match="commit is invalid"):
        _build(tmp_path, metadata=metadata)


def test_cli_writes_bounded_manifest(tmp_path, monkeypatch, capsys):
    reports = _reports(tmp_path)
    matrix = _adversarial_report(tmp_path / "adversarial.xml")
    crash = _crash_report(tmp_path / "github-crash.xml")
    output = tmp_path / "evidence" / "manifest.json"
    argv = [
        "release_evidence_manifest.py", "--junit", *map(str, reports),
        "--adversarial-junit", str(matrix),
        "--github-crash-junit", str(crash),
        "--containment-junit", str(_case_report(
            tmp_path / "containment.xml", sorted(REQUIRED_CONTAINMENT_CASES))),
        "--outage-junit", str(_case_report(
            tmp_path / "outage.xml", sorted(REQUIRED_OUTAGE_CASES))),
        *_docker_cli_arguments(docker_evidence(tmp_path)),
        "--output", str(output), "--commit", "a" * 40,
        "--repository", "owner/repository", "--run-id", "123",
        "--run-attempt", "1", "--workflow-ref",
        "owner/repository/.github/workflows/ci.yml@refs/heads/main",
        "--runner-os", "Linux", "--python-version", "3.12",
    ]
    monkeypatch.setattr("sys.argv", argv)

    assert main() == 0
    manifest = json.loads(output.read_text(encoding="utf-8"))
    assert manifest["source"]["commit"] == "a" * 40
    assert manifest["result"] == "passed"
    assert manifest["github_crash_matrix"]["cells"] == 28
    assert '"tests": 6' in capsys.readouterr().out


def test_ci_release_evidence_job_is_a_dependent_retained_check():
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["phase1-release-evidence"]
    assert set(job["needs"]) == {"scope", "lint-test-build", "docker-containment"}
    assert job["permissions"] == {"contents": "read"}
    steps = job["steps"]
    checkout = next(
        step for step in steps if step["name"] == "Checkout exact release candidate"
    )
    matrix = next(
        step for step in steps
        if step["name"] == "Execute Phase 1 production workflow matrix"
    )
    adversarial = next(
        step for step in steps
        if step["name"] == "Execute guarded mutation adversarial matrix"
    )
    validate = next(
        step for step in steps
        if step["name"] == "Validate and bind release evidence manifest"
    )
    upload = next(step for step in steps if step["name"] == "Preserve Phase 1 release evidence")
    assert checkout["with"]["persist-credentials"] is False
    assert all(case in matrix["run"] for case in REQUIRED_CASES)
    assert "test_mutation_adversarial_matrix.py" in adversarial["run"]
    assert "adversarial-matrix.xml" in adversarial["run"]
    assert "release_evidence_manifest.py" in validate["run"]
    assert "--adversarial-junit" in validate["run"]
    assert "--github-crash-junit" in validate["run"]
    assert upload["if"] == "always()"
    assert upload["uses"] == "actions/upload-artifact@v4"
    assert upload["with"]["retention-days"] == 90


def test_ci_runs_the_github_crash_matrix_as_a_mandatory_strict_step():
    """The crash matrix is a required, non-skippable part of the release record.

    ``xfail_strict`` is asserted here because JUnit cannot distinguish a
    non-strict xpass from a pass, so the manifest alone could not catch one.
    """
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    steps = workflow["jobs"]["phase1-release-evidence"]["steps"]
    crash = next(
        step for step in steps
        if step["name"] == "Execute GitHub crash-window matrix"
    )
    assert "tests/test_github_crash_window_matrix.py" in crash["run"]
    assert "github-crash-matrix.xml" in crash["run"]
    assert "-o xfail_strict=true" in crash["run"]
    assert "--basetemp=" in crash["run"]
    assert "if" not in crash, "the crash matrix step must never be conditional"


def test_ci_workflow_implements_the_dispatch_recovery_contract():
    workflow = yaml.load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"),
        Loader=yaml.BaseLoader,
    )
    assert workflow["run-name"] == "voscus:${{ inputs.voscus_correlation_id }}"
    correlation = workflow["on"]["workflow_dispatch"]["inputs"][
        "voscus_correlation_id"
    ]
    assert correlation["required"] == "true"
    assert correlation["type"] == "string"


# ---------------------------------------------------------------------------
# Both Docker proofs are bound into the release record (PR4)
# ---------------------------------------------------------------------------


def test_manifest_binds_both_docker_proofs_with_their_exact_case_sets(tmp_path):
    """PR3's outage proof is as much a part of the claim as the containment one.

    Binding only one would let the other regress silently while the manifest
    still reported green.
    """
    manifest = _build(tmp_path)
    containment = manifest["containment_proof"]
    outage = manifest["outage_proof"]
    assert containment["required_cases"] == sorted(REQUIRED_CONTAINMENT_CASES)
    assert containment["cases"] == len(REQUIRED_CONTAINMENT_CASES)
    assert outage["required_cases"] == sorted(REQUIRED_OUTAGE_CASES)
    assert outage["cases"] == len(REQUIRED_OUTAGE_CASES)
    assert len(containment["sha256"]) == 64 and len(outage["sha256"]) == 64


@pytest.mark.parametrize("proof", ["containment_path", "outage_path"])
@pytest.mark.parametrize("damage", ["missing", "skipped", "duplicate", "extra"])
def test_manifest_refuses_a_degraded_docker_proof(tmp_path, proof, damage):
    """A Docker suite that skipped must never be reportable as a passing proof."""
    required = sorted(
        REQUIRED_CONTAINMENT_CASES if proof == "containment_path"
        else REQUIRED_OUTAGE_CASES
    )
    cases, body = list(required), ""
    if damage == "missing":
        cases.pop()
    elif damage == "skipped":
        body = '<skipped type="pytest.skip" message="Docker unavailable" />'
    elif damage == "duplicate":
        cases.append(cases[0])
    else:
        cases.append("test_something_nobody_declared")
    report = _case_report(tmp_path / f"{proof}-{damage}.xml", cases, body=body)
    with pytest.raises(RuntimeError):
        _build(tmp_path, **{proof: report})


def test_manifest_refuses_an_empty_docker_proof(tmp_path):
    """Collecting nothing is not the same as proving nothing went wrong."""
    empty = _case_report(tmp_path / "empty.xml", [])
    with pytest.raises(RuntimeError):
        _build(tmp_path, containment_path=empty)


def test_every_enforcement_source_exists_and_is_hashed(tmp_path):
    """A missing source is a hard failure, not a quietly shorter list."""
    manifest = _build(tmp_path)
    enforcement = manifest["enforcement"]
    hashed = [source["file"] for source in enforcement["sources"]]
    assert hashed == list(ENFORCEMENT_SOURCES)
    assert len(enforcement["sha256"]) == 64
    for source in enforcement["sources"]:
        assert (ROOT / source["file"]).is_file(), source["file"]
        assert len(source["sha256"]) == 64


def test_the_enforcement_source_set_covers_every_required_group():
    """The groups the contract names, each represented by at least its anchor.

    Spelled out rather than left implicit: dropping a whole group from
    ENFORCEMENT_SOURCES would otherwise still pass the existence test above.
    """
    required = {
        "config/phase1_action_surface.yaml",
        "config/phase1_release_images.json",
        "config/phase1_aws_admission.json",
        "docs/phase1-enforcement-contract.md",
        "docker-compose.yml",
        "docker-compose.containment.yml",
        "docker-compose.release-images.yml",
        "containment/nginx.conf",
        "Dockerfile",
        "Dockerfile.agent",
        "scripts/validate_phase1_containment.py",
        ".github/workflows/sign-release-images.yml",
        "scripts/release_evidence_manifest.py",
        ".github/workflows/ci.yml",
        "scripts/release_signing.py",
        "infra/aws/admission-hook.yml",
        "infra/aws/admission_hook/handler.py",
        "tests/test_aws_ecs_admission.py",
        # The proof MODULES, not only their probes: the assertions live here.
        "scripts/containment_probe.py",
        "tests/test_containment_boundary.py",
        "scripts/control_plane_outage_probe.py",
        "scripts/outage_effect_sink.py",
        "tests/fixtures/Dockerfile.outage-sink",
        "tests/fixtures/docker-compose.outage.yml",
        "tests/outage_evidence_support.py",
        # What makes both Docker suites non-skippable.
        "tests/docker_support.py",
        "tests/test_control_plane_outage.py",
    }
    assert required <= set(ENFORCEMENT_SOURCES)


def test_the_enforcement_binding_changes_when_a_source_changes(tmp_path, monkeypatch):
    """The hash must actually cover content, not merely list filenames."""
    baseline = _build(tmp_path)["enforcement"]["sha256"]
    original = (ROOT / "config" / "phase1_action_surface.yaml").read_bytes()
    try:
        (ROOT / "config" / "phase1_action_surface.yaml").write_bytes(
            original + b"# incidental change" + bytes([10])
        )
        assert _build(tmp_path)["enforcement"]["sha256"] != baseline
    finally:
        (ROOT / "config" / "phase1_action_surface.yaml").write_bytes(original)


def test_manifest_refuses_a_missing_enforcement_source(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "scripts.release_evidence_manifest.ENFORCEMENT_SOURCES",
        (*ENFORCEMENT_SOURCES, "config/this_file_does_not_exist.yaml"),
    )
    with pytest.raises(RuntimeError, match="is missing"):
        _build(tmp_path)


def test_ci_uploads_both_docker_proofs_as_required_evidence():
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["docker-containment"]["steps"]
    upload = next(
        step for step in steps
        if step.get("uses", "").startswith("actions/upload-artifact")
    )
    assert upload["with"]["if-no-files-found"] == "error", (
        "a missing upload must fail the job; the release job cannot bind proofs "
        "it never receives"
    )
    junits = " ".join(str(step.get("run", "")) for step in steps)
    assert "containment-boundary.xml" in junits
    assert "control-plane-outage.xml" in junits
    # The topology validator is no longer invoked as a separate CI step: it runs
    # inside the containment proof, against the stack that proof actually starts,
    # and its verdict is retained as topology-validation.json. Regenerating a
    # topology here from placeholder secrets would attest to a configuration
    # nothing ever ran.
    assert "containment_evidence.py verify" in junits
    assert "capture-toolchain" in junits
    assert "record-binding" in junits


def test_the_release_job_binds_the_same_run_and_attempt_artifact():
    """A manifest must never cite a proof that ran against a different commit."""
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    release = workflow["jobs"]["phase1-release-evidence"]
    assert "docker-containment" in release["needs"]
    download = next(
        step for step in release["steps"]
        if step.get("uses", "").startswith("actions/download-artifact")
    )
    name = download["with"]["name"]
    assert "${{ github.run_id }}" in name and "${{ github.run_attempt }}" in name

    upload_name = next(
        step["with"]["name"] for step in workflow["jobs"]["docker-containment"]["steps"]
        if step.get("uses", "").startswith("actions/upload-artifact")
    )
    assert name == upload_name, "the download does not name the artifact that was uploaded"

    binding = " ".join(str(step.get("run", "")) for step in release["steps"])
    assert "--containment-junit" in binding
    assert "--outage-junit" in binding


def test_all_three_required_checks_are_named_consistently():
    """README and docs/deployment.md disagreed; deployment.md was right."""
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    required = {"lint-test-build", "docker-containment", "phase1-release-evidence"}
    # The rest are the scope/shard/coverage jobs the gate `lint-test-build` waits on.
    assert required <= set(workflow["jobs"])
    assert set(workflow["jobs"]) - required == {
        "scope", "lint", "test", "coverage", "docker-build",
    }
    for document in ("README.md", "docs/deployment.md"):
        text = (ROOT / document).read_text(encoding="utf-8")
        for check in ("lint-test-build", "docker-containment", "phase1-release-evidence"):
            assert check in text, f"{document} does not name {check}"


# ---------------------------------------------------------------------------
# Every Docker artifact is bound by verification, not by proximity
# ---------------------------------------------------------------------------


def test_every_docker_artifact_is_hashed_and_ordered_semantically(tmp_path):
    manifest = _build(tmp_path)
    docker = manifest["docker_evidence"]
    assert list(docker["artifacts"]) == list(DOCKER_EVIDENCE_ORDER)
    for name, record in docker["artifacts"].items():
        assert len(record["sha256"]) == 64, name
        assert record["file"], name
    assert len(docker["sha256"]) == 64


def test_the_combined_digest_ignores_probe_argument_order(tmp_path):
    """Semantic order, not CLI order: swapping the two probes changes nothing."""
    bundle = docker_evidence(tmp_path)
    first = _build(tmp_path, docker_evidence=bundle)["docker_evidence"]["sha256"]
    swapped = dict(bundle)
    swapped["containment_probes"] = list(reversed(bundle["containment_probes"]))
    second = _build(tmp_path, docker_evidence=swapped)["docker_evidence"]["sha256"]
    assert first == second


def test_the_unverifiable_source_digest_is_labelled_as_such(tmp_path):
    """It is recorded provenance, and the manifest must not imply otherwise.

    The unredacted topology is deliberately never retained, so nothing shipped
    can be used to recompute this digest. Saying so in the manifest is the only
    honest option.
    """
    provenance = _build(tmp_path)["topology_source_provenance"]
    assert provenance["independently_verifiable"] is False
    assert len(provenance["validated_source_sha256"]) == 64


AUXILIARY = [
    "effective_topology", "topology_validation", "runtime_attestation",
    "image_identity", "toolchain", "evidence_binding",
]


@pytest.mark.parametrize("artifact", AUXILIARY)
def test_a_missing_docker_artifact_is_refused(tmp_path, artifact):
    """Green JUnit is not enough; the auxiliary evidence must exist too."""
    bundle = docker_evidence(tmp_path)
    Path(bundle[artifact]).unlink()
    with pytest.raises((RuntimeError, OSError)):
        _build(tmp_path, docker_evidence=bundle)


@pytest.mark.parametrize("artifact", AUXILIARY)
def test_malformed_json_in_any_artifact_is_refused(tmp_path, artifact):
    bundle = docker_evidence(tmp_path)
    Path(bundle[artifact]).write_text("{not json", encoding="utf-8")
    with pytest.raises(RuntimeError, match="not readable JSON"):
        _build(tmp_path, docker_evidence=bundle)


def test_a_secret_bearing_artifact_is_refused(tmp_path):
    bundle = docker_evidence(tmp_path)
    document = json.loads(Path(bundle["evidence_binding"]).read_text(encoding="utf-8"))
    document["Env"] = ["VOSCUS_GITHUB_TOKEN=github-test-token"]
    Path(bundle["evidence_binding"]).write_bytes(evidence.serialize(document))
    with pytest.raises(RuntimeError, match="forbidden field|unknown field"):
        _build(tmp_path, docker_evidence=bundle)


def test_an_artifact_modified_after_its_digest_was_recorded_is_refused(tmp_path):
    """The topology verdict names a digest; changing the topology breaks it."""
    bundle = docker_evidence(tmp_path)
    topology = json.loads(Path(bundle["effective_topology"]).read_text(encoding="utf-8"))
    topology["services"]["voscus"]["environment"]["VOSCUS_EXTRA"] = "changed"
    Path(bundle["effective_topology"]).write_bytes(evidence.serialize(topology))
    with pytest.raises(RuntimeError, match="does not describe the retained"):
        _build(tmp_path, docker_evidence=bundle)


@pytest.mark.parametrize("count", [1, 3], ids=["one-probe", "three-probes"])
def test_exactly_two_probes_are_required(tmp_path, count):
    bundle = docker_evidence(tmp_path)
    probes = bundle["containment_probes"]
    bundle["containment_probes"] = (
        probes[:1] if count == 1 else [*probes, probes[0]]
    )
    with pytest.raises(RuntimeError, match="exactly 2|both claim phase"):
        _build(tmp_path, docker_evidence=bundle)


def test_two_probes_of_the_same_phase_are_refused(tmp_path):
    bundle = docker_evidence(tmp_path)
    bundle["containment_probes"] = [bundle["containment_probes"][0]] * 2
    with pytest.raises(RuntimeError, match="both claim phase"):
        _build(tmp_path, docker_evidence=bundle)


PROBE_DAMAGE = {
    "create ids differ": ("approved", {"create_operation_id": "op_other"},
                          "create operation differs"),
    "paths differ": ("approved", {"path": "elsewhere.txt"}, "different paths"),
    "approvals differ": ("approved", {"approval_id": "approval-2"},
                         "different approvals"),
    "create not warn": ("initial", {"create_decision": "ALLOW"}, "expected WARN"),
    "overwrite not escalate": ("approved", {"overwrite_decision": "ALLOW"},
                               "expected ESCALATE"),
    "initial not escalated": ("initial", {"brokered_overwrite": "applied"},
                              "escalated overwrite"),
    "approved not applied": ("approved", {"brokered_overwrite": "approval_pending"},
                             "applied overwrite"),
}


@pytest.mark.parametrize("label", sorted(PROBE_DAMAGE), ids=sorted(PROBE_DAMAGE))
def test_the_two_probe_phases_must_describe_one_mutation(tmp_path, label):
    phase, damage, match = PROBE_DAMAGE[label]
    bundle = docker_evidence(tmp_path)
    target = next(
        path for path in bundle["containment_probes"] if phase in Path(path).name
    )
    document = json.loads(Path(target).read_text(encoding="utf-8"))
    document.update(damage)
    Path(target).write_bytes(evidence.serialize(document))
    with pytest.raises(RuntimeError, match=match):
        _build(tmp_path, docker_evidence=bundle)


def test_image_identity_disagreeing_with_the_attestation_is_refused(tmp_path):
    bundle = docker_evidence(tmp_path)
    identity = json.loads(Path(bundle["image_identity"]).read_text(encoding="utf-8"))
    identity["services"][ATTESTED[0]]["image_id"] = "sha256:" + "b" * 64
    Path(bundle["image_identity"]).write_bytes(evidence.serialize(identity))
    with pytest.raises(RuntimeError, match="disagrees with the attestation"):
        _build(tmp_path, docker_evidence=bundle)


def test_image_identity_name_disagreeing_with_the_attestation_is_refused(tmp_path):
    bundle = docker_evidence(tmp_path)
    identity = json.loads(Path(bundle["image_identity"]).read_text(encoding="utf-8"))
    identity["services"][ATTESTED[0]]["image"] = "unrelated/image:latest"
    Path(bundle["image_identity"]).write_bytes(evidence.serialize(identity))
    with pytest.raises(RuntimeError, match="name.*disagrees with the attestation"):
        _build(tmp_path, docker_evidence=bundle)


def test_an_attestation_covering_the_wrong_services_is_refused(tmp_path):
    bundle = docker_evidence(tmp_path)
    attestation = json.loads(
        Path(bundle["runtime_attestation"]).read_text(encoding="utf-8")
    )
    attestation["services"].pop(ATTESTED[0])
    Path(bundle["runtime_attestation"]).write_bytes(evidence.serialize(attestation))
    with pytest.raises(RuntimeError, match="expected"):
        _build(tmp_path, docker_evidence=bundle)


def test_a_topology_missing_an_attested_service_is_refused(tmp_path):
    bundle = docker_evidence(tmp_path)
    topology = json.loads(Path(bundle["effective_topology"]).read_text(encoding="utf-8"))
    topology["services"].pop(ATTESTED[0])
    Path(bundle["effective_topology"]).write_bytes(evidence.serialize(topology))
    with pytest.raises(RuntimeError):
        _build(tmp_path, docker_evidence=bundle)


@pytest.mark.parametrize("field", ["commit", "run_id", "run_attempt"])
def test_binding_that_disagrees_with_the_manifest_metadata_is_refused(tmp_path, field):
    """A manifest must never cite evidence produced by a different run."""
    bundle = docker_evidence(tmp_path)
    binding = json.loads(Path(bundle["evidence_binding"]).read_text(encoding="utf-8"))
    binding[field] = "definitely-different"
    Path(bundle["evidence_binding"]).write_bytes(evidence.serialize(binding))
    with pytest.raises(RuntimeError, match=f"evidence binding {field}"):
        _build(tmp_path, docker_evidence=bundle)


@pytest.mark.parametrize(
    "damage,match",
    [({"conforming": False}, "conforming"),
     ({"findings": ["a finding"]}, "findings"),
     ({"redaction_version": "99"}, "redaction_version")],
    ids=["not-conforming", "has-findings", "bad-version"],
)
def test_a_non_conforming_topology_verdict_is_refused(tmp_path, damage, match):
    bundle = docker_evidence(tmp_path, validation=damage)
    with pytest.raises(RuntimeError, match=match):
        _build(tmp_path, docker_evidence=bundle)


def test_the_new_evidence_sources_are_hashed(tmp_path):
    hashed = {source["file"] for source in _build(tmp_path)["enforcement"]["sources"]}
    assert "scripts/containment_evidence.py" in hashed
    assert "tests/test_release_signing.py" in hashed
    assert "tests/test_containment_evidence.py" in hashed
    assert "tests/test_release_images.py" in hashed


def test_ci_passes_every_required_manifest_argument():
    """Derived from the parser, so a new requirement cannot skip CI wiring.

    This is what makes "bound" mean bound: a file copied next to the manifest but
    never passed to it would satisfy no check at all.
    """
    required = {
        action.option_strings[0]
        for action in _parser()._actions  # pylint: disable=protected-access
        if action.required and action.option_strings
    }
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    invocation = workflow.split("release_evidence_manifest.py", 1)[1]
    missing = sorted(flag for flag in required if flag not in invocation)
    assert not missing, f"ci.yml does not pass {missing}"


def test_ci_supplies_both_probe_phases_explicitly():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    invocation = workflow.split("release_evidence_manifest.py", 1)[1]
    assert invocation.count("--containment-probe") == 2


def test_the_completeness_gate_survives_a_later_failed_step():
    """A bare step-outcome condition still inherits Actions' implicit success().

    Without always(), a failing outage step would skip verification entirely and
    the missing evidence would surface much later as a confusing release error.
    """
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    steps = workflow["jobs"]["docker-containment"]["steps"]
    gate = next(
        step for step in steps
        if "containment_evidence.py" in str(step.get("run", ""))
        and "verify" in str(step.get("run", ""))
    )
    condition = str(gate["if"])
    assert "always()" in condition
    assert "steps.containment_proof.outcome" in condition


# ---------------------------------------------------------------------------
# Coherently rehashed evidence must still fail when it describes something unsafe
# ---------------------------------------------------------------------------
#
# These are the headline tests. Every digest agrees, every cross-reference
# resolves, and the retained topology-validation.json even claims conforming:
# true. The evidence is rejected anyway, because the artifacts are held to the
# contract rather than to their own account of themselves.


def rehash(bundle: dict) -> dict:
    """Rewrite topology-validation.json so it matches a mutated topology.

    This is what a real tamper looks like: not a corrupted digest, but an
    internally consistent set. A test that only broke a hash would prove nothing
    about semantics.
    """
    topology_path = Path(bundle["effective_topology"])
    validation_path = Path(bundle["topology_validation"])
    validation = json.loads(validation_path.read_text(encoding="utf-8"))
    validation["retained_redacted_sha256"] = hashlib.sha256(
        topology_path.read_bytes()
    ).hexdigest()
    validation_path.write_bytes(evidence.serialize(validation))
    return bundle


def test_a_rehashed_topology_with_enforcement_disabled_is_rejected(tmp_path):
    bundle = docker_evidence(tmp_path)
    path = Path(bundle["effective_topology"])
    topology = json.loads(path.read_text(encoding="utf-8"))
    topology["services"]["voscus"]["environment"][
        evidence.topology_validator.ENFORCEMENT_VAR
    ] = "false"
    path.write_bytes(evidence.serialize(topology))
    rehash(bundle)

    with pytest.raises(RuntimeError, match="Phase 1 containment contract"):
        _build(tmp_path, docker_evidence=bundle)


def test_a_rehashed_topology_with_an_unexpected_network_is_rejected(tmp_path):
    bundle = docker_evidence(tmp_path)
    path = Path(bundle["effective_topology"])
    topology = json.loads(path.read_text(encoding="utf-8"))
    topology["services"]["voscus"]["networks"]["provider_egress"] = None
    path.write_bytes(evidence.serialize(topology))
    rehash(bundle)

    with pytest.raises(RuntimeError, match="Phase 1 containment contract"):
        _build(tmp_path, docker_evidence=bundle)


def test_a_rehashed_insecure_attestation_is_rejected(tmp_path):
    """privileged: true, with every digest recomputed to agree."""
    bundle = docker_evidence(tmp_path)
    path = Path(bundle["runtime_attestation"])
    document = json.loads(path.read_text(encoding="utf-8"))
    document["services"]["voscus"]["privileged"] = True
    path.write_bytes(evidence.serialize(document))

    with pytest.raises(RuntimeError, match="privileged"):
        _build(tmp_path, docker_evidence=bundle)


# ---------------------------------------------------------------------------
# Runtime images are bound to the topology
# ---------------------------------------------------------------------------


def test_an_explicit_image_mismatch_is_rejected(tmp_path):
    """voscus-router declares `image:` and must be running exactly that."""
    bundle = docker_evidence(tmp_path)
    path = Path(bundle["runtime_attestation"])
    document = json.loads(path.read_text(encoding="utf-8"))
    document["services"]["voscus-router"]["image"] = "nginx:latest"
    path.write_bytes(evidence.serialize(document))

    with pytest.raises(RuntimeError, match="topology specifies"):
        _build(tmp_path, docker_evidence=bundle)


def test_a_built_image_mismatch_is_rejected(tmp_path):
    """A Compose-built service must be running `{project}-{service}`."""
    bundle = docker_evidence(tmp_path)
    path = Path(bundle["runtime_attestation"])
    document = json.loads(path.read_text(encoding="utf-8"))
    document["services"]["voscus"]["image"] = "attacker/backdoor:latest"
    path.write_bytes(evidence.serialize(document))

    with pytest.raises(RuntimeError, match="topology specifies"):
        _build(tmp_path, docker_evidence=bundle)


def test_a_topology_naming_an_unrelated_image_is_rejected(tmp_path):
    """Coherently rehashed, and still refused: the running image disagrees."""
    bundle = docker_evidence(tmp_path)
    path = Path(bundle["effective_topology"])
    topology = json.loads(path.read_text(encoding="utf-8"))
    topology["services"]["voscus-router"]["image"] = "someone-elses/nginx:1"
    path.write_bytes(evidence.serialize(topology))
    rehash(bundle)

    with pytest.raises(RuntimeError, match="topology specifies"):
        _build(tmp_path, docker_evidence=bundle)


def test_a_project_name_mismatch_is_rejected(tmp_path):
    """The attestation states its project; the topology names one too."""
    bundle = docker_evidence(tmp_path)
    path = Path(bundle["effective_topology"])
    topology = json.loads(path.read_text(encoding="utf-8"))
    topology["name"] = "a-different-project"
    path.write_bytes(evidence.serialize(topology))
    rehash(bundle)

    with pytest.raises(RuntimeError, match="retained topology names"):
        _build(tmp_path, docker_evidence=bundle)


def test_a_service_with_neither_image_nor_build_is_rejected(tmp_path):
    bundle = docker_evidence(tmp_path)
    path = Path(bundle["effective_topology"])
    topology = json.loads(path.read_text(encoding="utf-8"))
    topology["services"]["voscus"].pop("build", None)
    topology["services"]["voscus"].pop("image", None)
    path.write_bytes(evidence.serialize(topology))
    rehash(bundle)

    with pytest.raises(RuntimeError, match="neither an image nor a build"):
        _build(tmp_path, docker_evidence=bundle)


def test_the_correct_topology_and_runtime_evidence_passes(tmp_path):
    """The control for every rejection above."""
    manifest = _build(tmp_path)
    assert manifest["docker_evidence"]["artifacts"]["runtime-attestation"]["sha256"]
