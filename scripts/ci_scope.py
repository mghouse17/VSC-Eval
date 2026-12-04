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
FULL_NAMES = {"ci_scope.py", "conftest.py", "pyproject.toml", "gunicorn.conf.py", ".dockerignore",
              "retry_safe.py", "config.py", "errors.py", "models.py"}
FULL_STARTS = ("requirements", "Dockerfile", "docker-compose")
DOCKER_PREFIXES = ("containment/", ".github/", "scripts/containment_",
                   "scripts/validate_phase1_containment", "tests/docker_support",
                   "tests/test_containment_boundary", "tests/test_control_plane_outage")
DOCS_NAMES = {"LICENSE", ".gitignore", "CODEOWNERS", "MANIFEST.in"}


# Paths become shell words and workflow outputs, so only plain ones are accepted.
# Anything else fails the run rather than being quoted around.
_SAFE_PATH = re.compile(r"[A-Za-z0-9_./-]+")


class UnsafePathError(ValueError):
    """A changed or test path contains characters CI will not pass to a shell."""


def _require_safe(paths: Sequence[str]) -> None:
    bad = [p for p in paths if not _SAFE_PATH.fullmatch(p)]
    if bad:  # report a count only: the names are attacker-controlled log text
        raise UnsafePathError(f"{len(bad)} path(s) contain unsupported characters")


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
    # A test helper (tests/*_support.py, factories, __init__) is imported by tests we
    # can't find by name, so it is treated like shared code.
    helper = path.startswith("tests/") and not name.startswith("test_")
    return (helper or path.startswith(FULL_PREFIXES) or name in FULL_NAMES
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
    names = [dotted]
    parent = dotted.rsplit(".", 1)[0]
    if "." in parent:  # a package import (re-exports) counts; the top-level one is too broad
        names.append(parent)
    needle = re.compile("|".join(rf"\b{re.escape(n)}\b" for n in names))
    found = set()
    for test in tests:
        try:
            if needle.search((repo / test).read_text(encoding="utf-8", errors="replace")):
                found.add(test)
        except OSError:
            continue
    return found


_FULL = Scope("full", lint=True, docker=True)


def _unknown(path: str, direct: set[str]) -> bool:
    """A path we have no rule for: unknown Python, or a file type we don't recognise."""
    unknown_python = path.endswith(".py") and not direct and not path.startswith(
        ("src/", "tests/", "benchmarks/", "examples/", ".claude/"))
    unknown_type = not path.endswith((".py", ".md")) and not path.startswith(("docs/", ".claude/"))
    return unknown_python or unknown_type


def scope(paths: Sequence[str], repo: Path, *, full: bool = False) -> Scope:
    """Return the CI scope for these changed paths (relative to ``repo``)."""
    _require_safe(paths)
    docker = any(p.startswith(DOCKER_PREFIXES) or _name(p).startswith(FULL_STARTS)
                 for p in paths)
    if full or any(_is_full(p) for p in paths):
        return _FULL  # the release job binds the Docker evidence, so full implies it
    code = [p for p in paths if not _is_docs(p)]
    if not code:
        return Scope("docs", docker=docker)
    tests = sorted(str(t.relative_to(repo)) for t in (repo / "tests").rglob("test_*.py"))
    _require_safe(tests)
    selected: set[str] = set()
    unknown = False
    for path in code:
        direct = _direct_tests(path, tests)
        importers = set() if path.startswith("tests/") else _importers(path, repo, tests)
        selected |= direct | importers
        unknown = unknown or _unknown(path, direct)
    touches_src = any(p.startswith("src/") for p in code)
    if (unknown or len(selected) > MAX_SCOPED_TEST_FILES
            or (touches_src and not selected)):  # source nothing tests can't be scoped
        return _FULL
    return Scope("scoped", tuple(sorted(selected)), lint=touches_src, docker=docker)


def shard(repo: Path, index: int, count: int) -> list[str]:
    """Test files for runner ``index`` of ``count`` (1-based).

    Greedy by file size so the runners finish at about the same time; ties break by
    name so the split is the same on every runner and every run.
    """
    if not 1 <= index <= count:
        raise ValueError("shard index must be between 1 and the shard count")
    files = sorted(str(t.relative_to(repo)) for t in (repo / "tests").rglob("test_*.py"))
    _require_safe(files)
    size = {f: (repo / f).stat().st_size for f in files}
    bins: list[tuple[int, list[str]]] = [(0, []) for _ in range(count)]
    for name in sorted(files, key=lambda f: (-size[f], f)):
        lightest = min(range(count), key=lambda i: (bins[i][0], i))
        bins[lightest] = (bins[lightest][0] + size[name], bins[lightest][1] + [name])
    return sorted(bins[index - 1][1])


def _changed(base: str) -> list[str]:
    out = subprocess.run(["git", "diff", "--name-only", "-z", f"{base}...HEAD"],
                         check=True, capture_output=True, text=True).stdout
    return [p for p in out.split("\0") if p]


def main(argv: Sequence[str] | None = None) -> int:
    """Print ``key=value`` lines usable as GitHub Actions step outputs."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", help="git ref to diff against (changed paths)")
    parser.add_argument("--full", action="store_true", help="force the full run")
    parser.add_argument("--shard", metavar="K/N", help="print the test files for runner K of N")
    parser.add_argument("paths", nargs="*", help="explicit paths instead of --base")
    args = parser.parse_args(argv)
    if args.shard:
        index, _, count = args.shard.partition("/")
        try:
            print(" ".join(shard(Path.cwd(), int(index), int(count))))
        except UnsafePathError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return 0
    if not args.paths and not args.base and not args.full:
        parser.error("give --base, --full or paths")
    paths = args.paths or (_changed(args.base) if args.base else [])
    try:
        result = scope(paths, Path.cwd(), full=args.full)
    except UnsafePathError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"level={result.level}")
    print(f"lint={str(result.lint).lower()}")
    print(f"docker={str(result.docker).lower()}")
    print(f"tests={' '.join(result.tests)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
