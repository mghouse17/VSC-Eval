"""Windows-safe subprocess invocation for tests.

The audit recorded seven ``WinError`` "invalid handle" failures in
subprocess-oriented tests under ``--cov``, reran them in isolation, saw them
pass, and classified them as test-environment flakiness. They are not flaky —
they are deterministic, and the cause is in the tests rather than the product.

On Windows a child process inherits the parent's standard handles unless each
one is explicitly redirected. Under pytest's capture the inherited handles are
not real OS handles, so ``subprocess``'s ``_make_inheritable()`` fails with
``OSError: [WinError 6] The handle is invalid`` while duplicating whichever
handle was left inherited — ``p2cread`` for stdin, ``errwrite`` for stderr.
Whether a given call trips depends on which handles that call happens to leave
alone, which is why the failures looked intermittent and why isolated reruns
appeared to pass.

Every product call site already redirects all three
(``guarded_shell/process_control.py``, ``guarded_git/executor.py``,
``guarded_git/repository.py``, ``guarded_files/git_inspector.py``); only the
test helpers did not. This module gives tests one call that always redirects
all three, so the fix cannot be forgotten at a new call site.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Sequence

__all__ = ["run_isolated"]


def run_isolated(
    argv: Sequence[str],
    *,
    cwd: str | Path | None = None,
    check: bool = True,
    text: bool = True,
    timeout: float | None = 120,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    """Run ``argv`` with all three standard handles explicitly redirected.

    stdin is ``DEVNULL`` (these commands never read input, and a child blocking
    on a prompt would hang the suite); stdout and stderr are pipes. No handle is
    inherited, so the Windows duplication failure cannot occur.
    """
    return subprocess.run(  # nosec B603 - fixed argv, no shell
        list(argv),
        cwd=str(cwd) if cwd is not None else None,
        check=check,
        text=text,
        timeout=timeout,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
