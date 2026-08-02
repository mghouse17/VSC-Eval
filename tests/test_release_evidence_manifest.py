"""Release-runner evidence manifest and CI contract regressions."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from scripts.release_evidence_manifest import (
    ADVERSARIAL_BOUNDARIES,
    ADVERSARIAL_MUTATIONS,
    REQUIRED_ADVERSARIAL_CASES,
    REQUIRED_CASES,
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


def _adversarial_report(path: Path, *, missing: bool = False) -> Path:
    cases = sorted(REQUIRED_ADVERSARIAL_CASES)
    if missing:
        cases.pop()
    testcases = "".join(f'<testcase name="{case}" />' for case in cases)
    path.write_text(
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<testsuites><testsuite tests="{len(cases)}" failures="0" '
        f'errors="0" skipped="0">{testcases}</testsuite></testsuites>',
        encoding="utf-8",
    )
    return path


def test_manifest_binds_exact_green_matrix_and_report_hashes(tmp_path):
    reports = _reports(tmp_path)
    matrix = _adversarial_report(tmp_path / "adversarial.xml")
    manifest = build_manifest(reports, _metadata(), matrix)

    assert manifest["result"] == "passed"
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
        build_manifest(
            reports,
            _metadata(),
            _adversarial_report(tmp_path / "adversarial.xml"),
        )


def test_manifest_refuses_incomplete_adversarial_matrix(tmp_path):
    with pytest.raises(RuntimeError, match="adversarial evidence"):
        build_manifest(
            _reports(tmp_path),
            _metadata(),
            _adversarial_report(tmp_path / "adversarial.xml", missing=True),
        )


def test_manifest_refuses_unbound_source_identity(tmp_path):
    metadata = _metadata()
    metadata["commit"] = "not-a-commit"
    with pytest.raises(RuntimeError, match="commit is invalid"):
        build_manifest(
            _reports(tmp_path),
            metadata,
            _adversarial_report(tmp_path / "adversarial.xml"),
        )


def test_cli_writes_bounded_manifest(tmp_path, monkeypatch, capsys):
    reports = _reports(tmp_path)
    matrix = _adversarial_report(tmp_path / "adversarial.xml")
    output = tmp_path / "evidence" / "manifest.json"
    argv = [
        "release_evidence_manifest.py", "--junit", *map(str, reports),
        "--adversarial-junit", str(matrix),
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
    assert '"tests": 6' in capsys.readouterr().out


def test_ci_release_evidence_job_is_a_dependent_retained_check():
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["phase1-release-evidence"]
    assert set(job["needs"]) == {"lint-test-build", "docker-containment"}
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
    assert upload["if"] == "always()"
    assert upload["uses"] == "actions/upload-artifact@v4"
    assert upload["with"]["retention-days"] == 90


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
