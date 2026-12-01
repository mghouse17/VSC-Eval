"""Replay and concurrency harness: retries must never run an action twice.

Drives the real Voscus server over HTTP with the real ``voscus_sdk`` client.
Every request passes through a fault-injecting transport that, at random:

* ``lost_response`` — forwards the request, lets the server finish the action,
  then discards the reply and raises a read timeout (the worst case: the work
  happened but the caller cannot know);
* ``connect_timeout`` — fails before the request is sent;
* ``unavailable`` — answers 503 without reaching the server.

The SDK retries under the same idempotency key. When its retries run out the
simulated agent re-submits the same key itself. After an action first succeeds,
the agent replays it sequentially and then from several threads at once.

The harness counts, on the server side, how many times the filesystem executor
actually performed each action, and fails unless every action ran exactly once,
every reply for one key named the same operation, the workspace holds exactly
the expected files, and the audit hash chain verifies.

    python -m benchmarks.replay_harness --actions 1000
"""

# Benchmark scripts favour one readable top-to-bottom flow over small helpers.
# pylint: disable=too-many-locals,too-many-arguments

from __future__ import annotations

import argparse
import json
import logging
import random
import sqlite3
import sys
import threading
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from benchmarks import live_server
from voscus.db.audit_hash import verify_audit_chain
from voscus.guarded_files.executor import FilesystemExecutor
from voscus_sdk import FilesystemMkdir, FilesystemWrite, VoscusClient, VoscusError

FAULTS = ("none", "lost_response", "connect_timeout", "unavailable")
DEFAULT_FAULT_WEIGHTS = (0.55, 0.20, 0.10, 0.15)


class FaultInjectingTransport(httpx.BaseTransport):
    """Wrap a real HTTP transport and inject failures at random."""

    def __init__(self, rng: random.Random, weights: tuple[float, ...], stats: Counter,
                 lock: threading.Lock) -> None:
        self._inner = httpx.HTTPTransport()
        self._rng = rng
        self._weights = weights
        self._stats = stats
        self._lock = lock

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        with self._lock:
            fault = self._rng.choices(FAULTS, weights=self._weights)[0]
            self._stats["http_attempts"] += 1
            self._stats[f"fault_{fault}"] += 1
        if fault == "connect_timeout":
            raise httpx.ConnectTimeout("injected connect timeout", request=request)
        if fault == "unavailable":
            return httpx.Response(
                503, json={"error": {"code": "injected_unavailable",
                                     "message": "injected outage"}},
                request=request,
            )
        response = self._inner.handle_request(request)
        with self._lock:
            self._stats["reached_server"] += 1
        if fault == "lost_response":
            response.read()
            response.close()
            raise httpx.ReadTimeout("injected: response lost after server processed it",
                                    request=request)
        return response

    def close(self) -> None:
        self._inner.close()


@dataclass
class DispatchCounter:
    """Counts real executor dispatches per workspace path (server side)."""

    counts: Counter = field(default_factory=Counter)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def install(self) -> Any:
        """Patch the executor's write/mkdir handlers; returns an undo callable."""
        originals = {name: getattr(FilesystemExecutor, name)
                     for name in ("_do_write", "_do_mkdir")}

        def wrap(original):
            def counted(executor, request, *args, **kwargs):
                with self.lock:
                    self.counts[request.path] += 1
                return original(executor, request, *args, **kwargs)
            return counted

        for name, original in originals.items():
            setattr(FilesystemExecutor, name, wrap(original))

        def undo() -> None:
            for name, original in originals.items():
                setattr(FilesystemExecutor, name, original)
        return undo


def _client(base_url: str, transport: httpx.BaseTransport) -> VoscusClient:
    return VoscusClient(
        api_key=live_server.AGENT_KEY, base_url=base_url, transport=transport,
        default_project_id=live_server.PROJECT, max_retries=3,
        base_delay=0.001, max_delay=0.005, timeout=30.0,
    )


def _submit_until_success(client: VoscusClient, operation: Any, key: str,
                          stats: Counter, lock: threading.Lock,
                          max_agent_attempts: int = 25) -> str:
    """The simulated agent: re-submit the SAME key until Voscus answers."""
    for _ in range(max_agent_attempts):
        try:
            result = client.filesystem.execute(operation, idempotency_key=key)
            return result.operation_id
        except VoscusError:
            with lock:
                stats["agent_resubmits"] += 1
    raise RuntimeError(f"no answer for {key} after {max_agent_attempts} agent attempts")


def run(actions: int = 1000, *, sequential_replays: int = 2, concurrent_replays: int = 4,
        fault_weights: tuple[float, ...] = DEFAULT_FAULT_WEIGHTS, seed: int = 20261201,
        root: Path | None = None) -> dict[str, Any]:
    """Run the harness and return a result summary (raises on any violation)."""
    server = live_server.start(root)
    counter = DispatchCounter()
    undo = counter.install()
    stats: Counter = Counter()
    lock = threading.Lock()
    rng = random.Random(seed)
    replies: dict[str, set[str]] = defaultdict(set)
    expected: dict[str, str] = {}
    started = time.perf_counter()
    try:
        client = _client(server.base_url,
                         FaultInjectingTransport(rng, fault_weights, stats, lock))
        for index in range(actions):
            key = f"replay-{seed}-{index}"
            if index % 4 == 3:
                path, operation = f"d{index}", FilesystemMkdir(path=f"d{index}")
                expected[path] = "dir"
            else:
                path = f"f{index}.txt"
                operation = FilesystemWrite(path=path, content=f"action {index}\n".encode())
                expected[path] = "file"
            replies[key].add(_submit_until_success(client, operation, key, stats, lock))
            stats["logical_actions"] += 1
            for _ in range(sequential_replays):
                replies[key].add(_submit_until_success(client, operation, key, stats, lock))
                stats["sequential_replays"] += 1

            def concurrent(op=operation, k=key) -> None:
                local = _client(server.base_url, FaultInjectingTransport(
                    random.Random(rng.random()), fault_weights, stats, lock))
                try:
                    op_id = _submit_until_success(local, op, k, stats, lock)
                finally:
                    local.close()
                with lock:
                    replies[k].add(op_id)
                    stats["concurrent_replays"] += 1

            threads = [threading.Thread(target=concurrent) for _ in range(concurrent_replays)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        client.close()
        elapsed = time.perf_counter() - started
        return _verify(server, counter, stats, replies, expected, elapsed)
    finally:
        undo()
        server.stop()


def _verify(server, counter: DispatchCounter, stats: Counter,
            replies: dict[str, set[str]], expected: dict[str, str],
            elapsed: float) -> dict[str, Any]:
    ran_twice = sorted(path for path, n in counter.counts.items() if n > 1)
    never_ran = sorted(set(expected) - set(counter.counts))
    split_keys = sorted(key for key, ids in replies.items() if len(ids) != 1)
    on_disk_ok = all(
        (server.workspace / path).is_dir() if kind == "dir"
        else (server.workspace / path).is_file()
        for path, kind in expected.items()
    )
    stray = {
        str(p.relative_to(server.workspace)) for p in server.workspace.rglob("*")
        if p.is_file()
    } - {path for path, kind in expected.items() if kind == "file"}
    conn = sqlite3.connect(server.db_path)
    conn.row_factory = sqlite3.Row
    try:
        executions = conn.execute(
            "SELECT status, COUNT(*) FROM executions GROUP BY status").fetchall()
        chain = verify_audit_chain(conn)
    finally:
        conn.close()
    execution_counts = {row[0]: row[1] for row in executions}
    summary = {
        "logical_actions": stats["logical_actions"],
        "total_requests": (stats["logical_actions"] + stats["sequential_replays"]
                           + stats["concurrent_replays"] + stats["agent_resubmits"]),
        "http_attempts": stats["http_attempts"],
        "reached_server": stats["reached_server"],
        "injected": {f: stats[f"fault_{f}"] for f in FAULTS if f != "none"},
        "agent_resubmits_after_sdk_gave_up": stats["agent_resubmits"],
        "sequential_replays": stats["sequential_replays"],
        "concurrent_replays": stats["concurrent_replays"],
        "executor_dispatches": sum(counter.counts.values()),
        "actions_run_more_than_once": len(ran_twice),
        "actions_never_run": len(never_ran),
        "keys_with_conflicting_replies": len(split_keys),
        "executions_by_status": execution_counts,
        "workspace_matches_expected": on_disk_ok and not stray,
        "audit_events": chain.checked_count,
        "audit_chain_valid": chain.valid,
        "elapsed_seconds": round(elapsed, 1),
    }
    failures = []
    if ran_twice:
        failures.append(f"ran more than once: {ran_twice[:5]}")
    if never_ran:
        failures.append(f"never ran: {never_ran[:5]}")
    if split_keys:
        failures.append(f"conflicting replies: {split_keys[:5]}")
    if execution_counts != {"succeeded": len(expected)}:
        failures.append(f"unexpected executions: {execution_counts}")
    if not summary["workspace_matches_expected"]:
        failures.append(f"workspace mismatch (stray={sorted(stray)[:5]})")
    if not chain.valid:
        failures.append("audit hash chain failed verification")
    summary["passed"] = not failures
    summary["failures"] = failures
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--actions", type=int, default=1000)
    parser.add_argument("--sequential-replays", type=int, default=2)
    parser.add_argument("--concurrent-replays", type=int, default=4)
    parser.add_argument("--seed", type=int, default=20261201)
    args = parser.parse_args(argv)
    # Injected failures are expected; keep the SDK's per-error log lines quiet.
    logging.getLogger("voscus_sdk").setLevel(logging.CRITICAL)
    summary = run(args.actions, sequential_replays=args.sequential_replays,
                  concurrent_replays=args.concurrent_replays, seed=args.seed)
    print(json.dumps(summary, indent=2))
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
