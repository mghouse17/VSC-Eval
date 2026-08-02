"""Trusted one-time bootstrap for the disposable production Git workspace.

Run only as the ``voscus-git-transport`` Compose service. The script receives
no token argument: Git obtains its password from the service-owned askpass
helper and mounted secret file. It refuses every repository/ref except the
fixed public workflow proof and binds the checkout to the operator-inspected
main OID.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

WORKSPACE = Path("/workspace")
REMOTE = "https://github.com/mghouse17/voscus-production-agent-workflow-demo.git"
BRANCH = "codex/production-agent-workflow"
MAIN_REF = "refs/heads/main"
FEATURE_REF = f"refs/heads/{BRANCH}"
README_SHA256 = "1b5617325d5621cec6135528dae149ab90b02e62063221e5658bc0bc8e30bc52"
_OID = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")


class BootstrapError(RuntimeError):
    """A sanitized bootstrap precondition failure."""


def _git(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    environment = {
        "PATH": os.environ.get("PATH", ""),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_ASKPASS": os.environ.get("VOSCUS_GIT_ASKPASS_EXECUTABLE", ""),
        "VOSCUS_GIT_HTTPS_TOKEN_FILE": os.environ.get(
            "VOSCUS_GIT_HTTPS_TOKEN_FILE", ""
        ),
    }
    result = subprocess.run(
        ["git", "-C", str(WORKSPACE), *args], capture_output=True, text=True,
        check=False, env=environment, stdin=subprocess.DEVNULL,
    )
    if check and result.returncode != 0:
        raise BootstrapError(f"git bootstrap step failed: {args[0]}")
    return result


def _single_remote_oid(remote: str, ref: str) -> str | None:
    result = _git("ls-remote", remote, ref)
    lines = [line.split() for line in result.stdout.splitlines() if line.strip()]
    if not lines:
        return None
    if len(lines) != 1 or len(lines[0]) != 2 or lines[0][1] != ref:
        raise BootstrapError("remote ref inspection was ambiguous")
    oid = lines[0][0].lower()
    if not _OID.fullmatch(oid):
        raise BootstrapError("remote ref returned an invalid object id")
    return oid


def _require_empty_or_exact_readme() -> None:
    entries = {item.name for item in WORKSPACE.iterdir() if item.name != ".git"}
    if not entries:
        return
    if entries != {"README.md"}:
        raise BootstrapError("workspace contains unexpected entries")
    digest = hashlib.sha256((WORKSPACE / "README.md").read_bytes()).hexdigest()
    if digest != README_SHA256:
        raise BootstrapError("workspace README does not match the disposable repository")


def main() -> int:
    expected_main = os.environ.get("VOSCUS_BOOTSTRAP_MAIN_SHA", "").strip().lower()
    if not _OID.fullmatch(expected_main):
        raise BootstrapError("VOSCUS_BOOTSTRAP_MAIN_SHA is required and invalid")
    if not WORKSPACE.is_dir() or not (WORKSPACE / ".git").is_dir():
        raise BootstrapError("the split workspace/Git metadata mounts are unavailable")
    if not os.environ.get("VOSCUS_GIT_HTTPS_TOKEN_FILE"):
        raise BootstrapError("the Git transport credential is unavailable")
    if not os.environ.get("VOSCUS_GIT_ASKPASS_EXECUTABLE"):
        raise BootstrapError("the fixed askpass helper is unavailable")
    _require_empty_or_exact_readme()

    if _git("rev-parse", "--git-dir", check=False).returncode != 0:
        _git("init", "--initial-branch", "main")
    remote_result = _git("remote", "get-url", "origin", check=False)
    if remote_result.returncode == 0:
        if remote_result.stdout.strip() != REMOTE:
            raise BootstrapError("origin is not the fixed disposable repository")
    else:
        _git("remote", "add", "origin", REMOTE)

    observed_main = _single_remote_oid("origin", MAIN_REF)
    if observed_main != expected_main:
        raise BootstrapError("remote main moved after operator inspection")
    if _single_remote_oid("origin", FEATURE_REF) is not None:
        raise BootstrapError("the disposable feature branch already exists")

    _git("fetch", "--no-tags", "origin", f"{MAIN_REF}:refs/remotes/origin/main")
    fetched = _git("rev-parse", "refs/remotes/origin/main").stdout.strip().lower()
    if fetched != expected_main:
        raise BootstrapError("fetched main does not match the inspected object id")
    _git("checkout", "-B", BRANCH, expected_main)
    if _git("status", "--porcelain").stdout.strip():
        raise BootstrapError("bootstrapped workspace is not clean")
    _require_empty_or_exact_readme()
    print(json.dumps({
        "bootstrap": "production-git-v1", "repository": REMOTE,
        "branch": BRANCH, "main_sha": expected_main, "status": "ready",
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BootstrapError as exc:
        print(json.dumps({
            "bootstrap": "production-git-v1", "status": "failed",
            "error": str(exc),
        }, sort_keys=True), file=sys.stderr)
        raise SystemExit(2) from exc
