"""Release-runner evidence manifest and CI contract regressions."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from scripts.release_evidence_manifest import (
    ADVERSARIAL_BOUNDARIES,
    ADVERSARIAL_MUTATIONS,
    GITHUB_CRASH_CONTRACT_SOURCES,
    GITHUB_CRASH_OPERATIONS,
    GITHUB_CRASH_WINDOWS,
    REQUIRED_ADVERSARIAL_CASES,
    REQUIRED_CASES,
    REQUIRED_GITHUB_CRASH_CASES,
    TEST_CONTRACT_VERSION,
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
    return build_manifest(paths, metadata, adversarial, crash)


def test_manifest_binds_exact_green_matrix_and_report_hashes(tmp_path):
    manifest = _build(tmp_path)

    assert manifest["result"] == "passed"
    assert manifest["schema_version"] == "1.2"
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
