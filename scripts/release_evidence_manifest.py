"""Validate Phase 1 release JUnit evidence and emit a bounded manifest."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import xml.etree.ElementTree as etree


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
TEST_CONTRACT_VERSION = "2026.08-github-crash-window-matrix-2"

# The contract hash must cover the harness as well as the matrix module: almost
# all of the behaviour under test lives in the support module, so hashing only
# the parametrized file would advertise a binding it does not actually have.
GITHUB_CRASH_CONTRACT_SOURCES = (
    "tests/test_github_crash_window_matrix.py",
    "tests/github_crash_matrix_support.py",
    "tests/github_crash_matrix_server.py",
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


def build_manifest(
    paths: list[Path], metadata: dict[str, str], adversarial_path: Path,
    github_crash_path: Path,
) -> dict[str, object]:
    """Require the exact green workflow matrix and return its safe manifest."""
    _validate_metadata(metadata)
    reports, tests = _validate_case_reports(
        paths, REQUIRED_CASES, "release evidence",
    )
    return {
        "schema_version": "1.2",
        "evidence_type": "voscus-phase1-production-workflow-matrix",
        "result": "passed",
        "tests": tests,
        "required_cases": sorted(REQUIRED_CASES),
        "reports": reports,
        "adversarial_matrix": _validate_adversarial_report(adversarial_path),
        "github_crash_matrix": _validate_github_crash_report(github_crash_path),
        "contract": _contract_binding(),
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
