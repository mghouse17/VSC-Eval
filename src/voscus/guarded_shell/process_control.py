"""Process spawning, containment, and deadlock-safe output capture (S4, S5, S10).

``ProcessController`` runs a child with ``shell=False`` inside an isolated process
group, drains stdout/stderr concurrently with bounded retained buffers (continuing
to drain after truncation), enforces wall-clock and idle timeouts, and terminates
+ verifies the whole process tree. POSIX termination is verified via the process
group; Windows termination is best-effort (documented) unless a Job Object is
available.
"""

from __future__ import annotations

import hashlib
import os
import signal
import subprocess  # nosec B404 - argv only, shell=False
import threading
import time
from dataclasses import dataclass
from typing import IO

from voscus.guarded_shell.config import GuardedShellConfig
from voscus.guarded_shell.models import TerminationStatus

__all__ = ["ProcessController", "ProcessRunResult"]

_READ_CHUNK = 65536
_POLL_INTERVAL = 0.05
_TERM_GRACE_SECONDS = 5.0


@dataclass
# pylint: disable=too-many-instance-attributes
class ProcessRunResult:
    """Outcome of running a child process."""

    spawn_failed: bool
    exit_code: int | None
    timed_out: bool
    termination_status: TerminationStatus
    stdout: bytes
    stderr: bytes
    stdout_observed: int
    stderr_observed: int
    truncated: bool
    stdout_sha256: str
    stderr_sha256: str
    line_count: int
    duration_seconds: float


class _StreamReader(threading.Thread):
    """Continuously drains a pipe, retaining up to ``limit`` bytes (S10)."""

    def __init__(self, stream: IO[bytes], limit: int) -> None:
        super().__init__(daemon=True)
        self._stream = stream
        self._limit = limit
        self.buffer = bytearray()
        self.observed = 0
        self.lines = 0
        self.truncated = False
        self.last_activity = time.monotonic()
        self._hash = hashlib.sha256()

    def run(self) -> None:
        # read1 (buffered) or read (raw FileIO from bufsize=0): both return after
        # a single underlying read, so a full pipe never deadlocks the reader.
        read = getattr(self._stream, "read1", self._stream.read)
        try:
            while True:
                chunk = read(_READ_CHUNK)
                if not chunk:
                    break
                self.observed += len(chunk)
                self.lines += chunk.count(b"\n")
                self._hash.update(chunk)
                self.last_activity = time.monotonic()
                remaining = self._limit - len(self.buffer)
                if remaining > 0:
                    self.buffer += chunk[:remaining]
                if len(chunk) > max(remaining, 0):
                    self.truncated = True  # keep draining, discard excess
        except (OSError, ValueError):
            pass

    @property
    def sha256(self) -> str:
        return self._hash.hexdigest()


class ProcessController:
    """Spawns, contains, and terminates guarded child processes."""

    def __init__(self, config: GuardedShellConfig) -> None:
        self._config = config

    def run(  # pylint: disable=too-many-locals,too-many-arguments
        self,
        argv: list[str],
        *,
        cwd: str,
        env: dict[str, str],
        stdin_bytes: bytes,
        timeout_seconds: float,
    ) -> ProcessRunResult:
        """Run ``argv`` to completion or timeout with bounded, drained output."""
        started = time.monotonic()
        try:
            proc = self._spawn(argv, cwd=cwd, env=env, use_stdin=bool(stdin_bytes))
        except (OSError, ValueError):
            return ProcessRunResult(
                spawn_failed=True, exit_code=None, timed_out=False,
                termination_status=TerminationStatus.NOT_APPLICABLE,
                stdout=b"", stderr=b"", stdout_observed=0, stderr_observed=0,
                truncated=False, stdout_sha256=hashlib.sha256().hexdigest(),
                stderr_sha256=hashlib.sha256().hexdigest(), line_count=0,
                duration_seconds=time.monotonic() - started,
            )

        assert proc.stdout is not None and proc.stderr is not None
        out_reader = _StreamReader(proc.stdout, self._config.max_output_bytes)
        err_reader = _StreamReader(proc.stderr, self._config.max_output_bytes)
        out_reader.start()
        err_reader.start()
        self._write_stdin(proc, stdin_bytes)

        timed_out, termination = self._await(proc, started, timeout_seconds,
                                             out_reader, err_reader)
        out_reader.join(timeout=_TERM_GRACE_SECONDS)
        err_reader.join(timeout=_TERM_GRACE_SECONDS)
        self._close(proc)

        return ProcessRunResult(
            spawn_failed=False,
            exit_code=proc.returncode,
            timed_out=timed_out,
            termination_status=termination,
            stdout=bytes(out_reader.buffer),
            stderr=bytes(err_reader.buffer),
            stdout_observed=out_reader.observed,
            stderr_observed=err_reader.observed,
            truncated=out_reader.truncated or err_reader.truncated,
            stdout_sha256=out_reader.sha256,
            stderr_sha256=err_reader.sha256,
            line_count=out_reader.lines + err_reader.lines,
            duration_seconds=time.monotonic() - started,
        )

    def _spawn(
        self, argv: list[str], *, cwd: str, env: dict[str, str], use_stdin: bool
    ) -> subprocess.Popen[bytes]:
        kwargs: dict[str, object] = {
            "cwd": cwd,
            "env": env,
            "stdin": subprocess.PIPE if use_stdin else subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "bufsize": 0,
        }
        if os.name == "nt":  # pragma: no cover - platform specific
            kwargs["creationflags"] = getattr(
                subprocess, "CREATE_NEW_PROCESS_GROUP", 0
            )
        else:
            kwargs["start_new_session"] = True  # own process group for killpg
        return subprocess.Popen(argv, **kwargs)  # nosec B603 - fixed argv, no shell

    def _write_stdin(self, proc: subprocess.Popen[bytes], stdin_bytes: bytes) -> None:
        if not stdin_bytes or proc.stdin is None:
            return

        def _writer() -> None:
            try:
                proc.stdin.write(stdin_bytes)  # type: ignore[union-attr]
                proc.stdin.close()  # type: ignore[union-attr]
            except (OSError, ValueError):
                pass

        threading.Thread(target=_writer, daemon=True).start()

    def _await(  # pylint: disable=too-many-arguments
        self,
        proc: subprocess.Popen[bytes],
        started: float,
        timeout_seconds: float,
        out_reader: _StreamReader,
        err_reader: _StreamReader,
    ) -> tuple[bool, TerminationStatus]:
        deadline = started + timeout_seconds
        idle = self._config.idle_timeout_seconds
        while proc.poll() is None:
            now = time.monotonic()
            last = max(out_reader.last_activity, err_reader.last_activity)
            if now >= deadline or (now - last) > idle:
                return True, self._terminate_tree(proc)
            time.sleep(_POLL_INTERVAL)
        return False, TerminationStatus.NOT_APPLICABLE

    def _terminate_tree(self, proc: subprocess.Popen[bytes]) -> TerminationStatus:
        if os.name == "nt":  # pragma: no cover - platform specific
            return self._terminate_windows(proc)
        return self._terminate_posix(proc)

    def _terminate_posix(  # pylint: disable=no-member
        self, proc: subprocess.Popen[bytes]
    ) -> TerminationStatus:
        # os.getpgid/os.killpg/signal.SIGKILL are POSIX-only; this method is only
        # reached on POSIX (guarded by os.name in _terminate_tree).
        try:
            pgid = os.getpgid(proc.pid)
        except ProcessLookupError:
            return TerminationStatus.VERIFIED
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(pgid, sig)
            except ProcessLookupError:
                return TerminationStatus.VERIFIED
            deadline = time.monotonic() + _TERM_GRACE_SECONDS
            while time.monotonic() < deadline:
                try:
                    os.killpg(pgid, 0)
                except ProcessLookupError:
                    return TerminationStatus.VERIFIED
                if proc.poll() is not None and sig is signal.SIGKILL:
                    break
                time.sleep(_POLL_INTERVAL)
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return TerminationStatus.VERIFIED
        return TerminationStatus.UNKNOWN

    def _terminate_windows(
        self, proc: subprocess.Popen[bytes]
    ) -> TerminationStatus:  # pragma: no cover - platform specific
        # Best-effort whole-tree kill without a Job Object (documented, S5).
        try:
            subprocess.run(  # nosec B603,B607 - fixed argv, no shell
                ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                capture_output=True, stdin=subprocess.DEVNULL, timeout=10, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
        try:
            proc.kill()
        except OSError:
            pass
        return TerminationStatus.BEST_EFFORT

    @staticmethod
    def _close(proc: subprocess.Popen[bytes]) -> None:
        for stream in (proc.stdout, proc.stderr, proc.stdin):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
