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
_SOURCE_FIELDS = frozenset({
    "commit", "repository", "run_id", "run_attempt", "workflow_ref",
    "runner_os", "python_version",
})


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--junit", nargs="+", required=True)
    parser.add_argument("--adversarial-junit", required=True)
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


def _validate_adversarial_report(path: Path) -> dict[str, object]:
    content = path.resolve(strict=True).read_bytes()
    root = etree.fromstring(content)
    counts = _suite_counts(root)
    cases = {
        item.get("name", "") for item in root.iter("testcase") if item.get("name")
    }
    if counts[1:] != (0, 0, 0):
        raise RuntimeError(
            "adversarial evidence contains failed, errored, or skipped tests"
        )
    if cases != REQUIRED_ADVERSARIAL_CASES or counts[0] != len(
        REQUIRED_ADVERSARIAL_CASES
    ):
        missing = sorted(REQUIRED_ADVERSARIAL_CASES - cases)
        unexpected = sorted(cases - REQUIRED_ADVERSARIAL_CASES)
        raise RuntimeError(
            "adversarial evidence does not contain the exact required matrix "
            f"(missing={missing}, unexpected={unexpected}, tests={counts[0]})"
        )
    return {
        "boundaries": list(ADVERSARIAL_BOUNDARIES),
        "cells": counts[0],
        "file": path.name,
        "mutations": list(ADVERSARIAL_MUTATIONS),
        "sha256": hashlib.sha256(content).hexdigest(),
    }


def build_manifest(
    paths: list[Path], metadata: dict[str, str], adversarial_path: Path,
) -> dict[str, object]:
    """Require the exact green workflow matrix and return its safe manifest."""
    _validate_metadata(metadata)
    if not paths:
        raise RuntimeError("at least one JUnit report is required")
    cases: set[str] = set()
    reports: list[dict[str, object]] = []
    totals = [0, 0, 0, 0]
    for path in sorted(paths):
        content = path.resolve(strict=True).read_bytes()
        root = etree.fromstring(content)
        counts = _suite_counts(root)
        totals = [current + value for current, value in zip(totals, counts)]
        cases.update(
            item.get("name", "") for item in root.iter("testcase")
            if item.get("name")
        )
        reports.append({
            "file": path.name,
            "sha256": hashlib.sha256(content).hexdigest(),
            "tests": counts[0],
        })
    if totals[1:] != [0, 0, 0]:
        raise RuntimeError("release evidence contains failed, errored, or skipped tests")
    if cases != REQUIRED_CASES or totals[0] != len(REQUIRED_CASES):
        missing = sorted(REQUIRED_CASES - cases)
        unexpected = sorted(cases - REQUIRED_CASES)
        raise RuntimeError(
            "release evidence does not contain the exact required matrix "
            f"(missing={missing}, unexpected={unexpected}, tests={totals[0]})"
        )
    return {
        "schema_version": "1.1",
        "evidence_type": "voscus-phase1-production-workflow-matrix",
        "result": "passed",
        "tests": totals[0],
        "required_cases": sorted(REQUIRED_CASES),
        "reports": reports,
        "adversarial_matrix": _validate_adversarial_report(adversarial_path),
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
