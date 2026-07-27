"""ProcessController tests: capture, deadlock-safety, timeouts, tree kill (S4, S10)."""

from __future__ import annotations

from pathlib import Path

from voscus.guarded_shell.models import TerminationStatus
from voscus.guarded_shell.process_control import ProcessController
from tests.guarded_shell_support import PYEXE, make_config


def _controller(tmp_path, **overrides):
    return ProcessController(make_config(tmp_path, **overrides))


def _run(controller, code, *, timeout=30.0):
    return controller.run(
        [PYEXE, "-c", code], cwd=str(Path.cwd()), env={}, stdin_bytes=b"",
        timeout_seconds=timeout,
    )


def test_captures_stdout_and_exit_code(tmp_path: Path):
    result = _run(_controller(tmp_path), "print('hello-out')")
    assert result.spawn_failed is False
    assert result.exit_code == 0
    assert b"hello-out" in result.stdout
    assert result.timed_out is False
    assert len(result.stdout_sha256) == 64


def test_nonzero_exit_code(tmp_path: Path):
    result = _run(_controller(tmp_path), "import sys; sys.exit(3)")
    assert result.exit_code == 3


def test_high_volume_output_does_not_deadlock(tmp_path: Path):
    # Write far more than the retained buffer to BOTH streams; must not hang.
    controller = _controller(tmp_path, max_output_bytes=1024)
    code = (
        "import sys\n"
        "sys.stdout.write('o' * 500000)\n"
        "sys.stderr.write('e' * 500000)\n"
    )
    result = _run(controller, code)
    assert result.exit_code == 0
    assert result.truncated is True
    assert len(result.stdout) <= 1024
    assert result.stdout_observed >= 500000  # full stream observed + hashed


def test_wall_clock_timeout_terminates(tmp_path: Path):
    controller = _controller(tmp_path, idle_timeout_seconds=60)
    result = controller.run(
        [PYEXE, "-c", "import time; time.sleep(30)"],
        cwd=str(Path.cwd()), env={}, stdin_bytes=b"", timeout_seconds=1.0,
    )
    assert result.timed_out is True
    assert result.termination_status in (
        TerminationStatus.VERIFIED, TerminationStatus.BEST_EFFORT
    )


def test_idle_timeout_terminates(tmp_path: Path):
    controller = _controller(tmp_path, idle_timeout_seconds=1)
    result = controller.run(
        [PYEXE, "-c", "import time; print('x', flush=True); time.sleep(30)"],
        cwd=str(Path.cwd()), env={}, stdin_bytes=b"", timeout_seconds=30.0,
    )
    assert result.timed_out is True


def test_stdin_delivered(tmp_path: Path):
    result = _run(
        _controller(tmp_path),
        "import sys; data=sys.stdin.read(); print('got', len(data))",
    ) if False else _controller(tmp_path).run(
        [PYEXE, "-c", "import sys; sys.stdout.write(sys.stdin.read())"],
        cwd=str(Path.cwd()), env={}, stdin_bytes=b"piped-input", timeout_seconds=30.0,
    )
    assert b"piped-input" in result.stdout


def test_spawn_failure_is_reported(tmp_path: Path):
    controller = _controller(tmp_path)
    result = controller.run(
        [str(tmp_path / "nonexistent-binary")], cwd=str(Path.cwd()), env={},
        stdin_bytes=b"", timeout_seconds=5.0,
    )
    assert result.spawn_failed is True
    assert result.exit_code is None
