#!/usr/bin/env python3
"""List changed files and decide which checks they need. Unknown paths get every check."""
import subprocess
import sys


def changed_files() -> list[str]:
    """Return changed, staged and untracked paths, including both sides of a rename."""
    out = subprocess.run(
        ["git", "status", "--porcelain=v1", "-z", "--untracked-files=all"],
        check=True, capture_output=True, text=True).stdout
    entries = iter(out.split("\0"))
    paths = []
    for entry in entries:
        if not entry:
            continue
        paths.append(entry[3:])
        if "R" in entry[:2] or "C" in entry[:2]:
            paths.append(next(entries))
    return sorted(set(paths))


def is_docs(path: str) -> bool:
    """Plain documentation, never agent or runtime configuration."""
    if path.startswith(("src/", ".claude/", ".github/", "policies/", "config/", "containment/")):
        return False
    if path.rsplit("/", 1)[-1] in ("CLAUDE.md", "AGENTS.md"):
        return False
    return path.startswith("docs/") or path.endswith(".md")


def route(paths: list[str]) -> tuple[bool, bool]:
    """Return (needs code review and tests, needs security review)."""
    code = any(not is_docs(p) for p in paths)
    security = any(not (is_docs(p) or p.startswith(("tests/", "benchmarks/"))) for p in paths)
    return code, security


def main() -> int:
    """Print the scope; arguments narrow it to this change's files."""
    paths = sys.argv[1:] or changed_files()
    code, security = route(paths)
    print("FILES:")
    print("\n".join(f"  {p}" for p in paths) or "  (none)")
    print(f"TESTS_AND_CODE_REVIEW: {'yes' if code else 'no'}")
    print(f"SECURITY_REVIEW: {'yes' if security else 'no'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
