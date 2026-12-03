#!/usr/bin/env python3
"""Decide how much CI a change needs, from the changed paths alone.

Three levels, mirroring the local test tiers:

* ``docs``   - nothing to lint or test.
* ``scoped`` - lint, plus only the test files that belong to the change.
* ``full``   - everything: structural or shared code, unknown paths, too many
  dependent tests, or ``--full`` (pushes to master and the staging promotion).

Unknown paths always escalate to ``full``; the point is to be fast for changes we
understand, never to guess about ones we don't.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

# Above this many dependent test files the change is effectively global.
MAX_SCOPED_TEST_FILES = 40

# Code whose effects are not visible through imports (migrations are globbed,
# policies are loaded by path, the rest changes what every test runs against).
FULL_PREFIXES = (
    "src/voscus/db/", "src/voscus/engine/", "src/voscus/domain_model/",
    "src/voscus/transport/", "src/voscus/bundled_policies/", "policies/", "config/",
    ".github/", "containment/",
)
FULL_NAMES = {"conftest.py", "pyproject.toml", "gunicorn.conf.py", ".dockerignore",
              "retry_safe.py", "config.py"}
FULL_STARTS = ("requirements", "Dockerfile", "docker-compose")
DOCKER_PREFIXES = ("containment/", ".github/", "scripts/containment_",
                   "scripts/validate_phase1_containment", "tests/docker_support",
                   "tests/test_containment_boundary", "tests/test_control_plane_outage")
DOCS_NAMES = {"LICENSE", ".gitignore", "CODEOWNERS", "MANIFEST.in"}


@dataclass(frozen=True)
class Scope:
    """What CI should run for a change."""

    level: str
    tests: tuple[str, ...] = ()
    lint: bool = False
    docker: bool = False


def _name(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def _is_docs(path: str) -> bool:
    if path.startswith(".claude/hooks/"):
        return False
    return (path.startswith(("docs/", ".claude/")) or path.endswith(".md")
            or _name(path) in DOCS_NAMES)


def _is_full(path: str) -> bool:
    name = _name(path)
    return (path.startswith(FULL_PREFIXES) or name in FULL_NAMES
            or name.startswith(FULL_STARTS) or path == "src/voscus/routes/support.py")


def _direct_tests(path: str, tests: list[str]) -> set[str]:
    """Test files that belong to a changed file by naming convention."""
    if path.startswith("tests/"):
        return {path} if _name(path).startswith("test_") else set()
    if path.startswith("benchmarks/"):
        return {t for t in tests if _name(t) == "test_benchmarks.py"}
    if path.startswith(".claude/hooks/"):
        return {t for t in tests if _name(t) in ("test_claude_hooks.py", "test_review_tooling.py")}
    parts = path.removesuffix(".py").split("/")
    module = parts[-1]
    package = parts[-2] if len(parts) > 1 else module
    wanted = [rf"test_{module}(_.*)?\.py", rf"test_{package}_{module}(_.*)?\.py",
              rf"test_{package}\.py"]
    pattern = re.compile("|".join(wanted))
    return {t for t in tests if pattern.fullmatch(_name(t))}


def _importers(path: str, repo: Path, tests: list[str]) -> set[str]:
    """Test files that import the changed module, found by name in their source."""
    if not path.endswith(".py") or path.startswith(("tests/", "scripts/")):
        return set()
    dotted = path.removeprefix("src/").removesuffix(".py").replace("/", ".")
    needle = re.compile(rf"\b{re.escape(dotted)}\b")
    found = set()
    for test in tests:
        try:
            if needle.search((repo / test).read_text(encoding="utf-8", errors="replace")):
                found.add(test)
        except OSError:
            continue
    return found


def scope(paths: Sequence[str], repo: Path, *, full: bool = False) -> Scope:
    """Return the CI scope for these changed paths (relative to ``repo``)."""
    docker = full or any(p.startswith(DOCKER_PREFIXES) or _name(p).startswith(FULL_STARTS)
                         for p in paths)
    if full or any(_is_full(p) for p in paths):
        return Scope("full", lint=True, docker=docker)
    code = [p for p in paths if not _is_docs(p)]
    if not code:
        return Scope("docs", docker=docker)
    tests = sorted(str(t.relative_to(repo)) for t in (repo / "tests").rglob("test_*.py"))
    selected: set[str] = set()
    for path in code:
        direct = _direct_tests(path, tests)
        importers = set() if path.startswith("tests/") else _importers(path, repo, tests)
        selected |= direct | importers
        if not direct and path.endswith(".py") and not path.startswith(
                ("src/", "tests/", "scripts/", "benchmarks/", "examples/", ".claude/")):
            return Scope("full", lint=True, docker=docker)  # unknown python: don't guess
        if not path.endswith((".py", ".md")) and not path.startswith(("docs/", ".claude/")):
            return Scope("full", lint=True, docker=docker)  # unknown file type
    if len(selected) > MAX_SCOPED_TEST_FILES:
        return Scope("full", lint=True, docker=docker)
    return Scope("scoped", tuple(sorted(selected)), lint=any(
        p.startswith("src/") for p in code), docker=docker)


def _changed(base: str) -> list[str]:
    out = subprocess.run(["git", "diff", "--name-only", "-z", f"{base}...HEAD"],
                         check=True, capture_output=True, text=True).stdout
    return [p for p in out.split("\0") if p]


def main(argv: Sequence[str] | None = None) -> int:
    """Print ``key=value`` lines usable as GitHub Actions step outputs."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", help="git ref to diff against (changed paths)")
    parser.add_argument("--full", action="store_true", help="force the full run")
    parser.add_argument("paths", nargs="*", help="explicit paths instead of --base")
    args = parser.parse_args(argv)
    if not args.paths and not args.base and not args.full:
        parser.error("give --base, --full or paths")
    paths = args.paths or (_changed(args.base) if args.base else [])
    result = scope(paths, Path.cwd(), full=args.full)
    print(f"level={result.level}")
    print(f"lint={str(result.lint).lower()}")
    print(f"docker={str(result.docker).lower()}")
    print(f"tests={' '.join(result.tests)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
