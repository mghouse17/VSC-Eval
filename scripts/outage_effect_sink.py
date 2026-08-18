"""Append-only network effect sink for the control-plane outage proof.

A fake credential proves nothing: a request that reached the provider and was
rejected still left the trust boundary. This sink claims the provider hostname
on the provider-egress network and records every accepted TCP connection, so the
outage test can assert that **zero attempts** were made rather than merely that
none succeeded.

Design constraints, each load-bearing:

* **Append-only, never reset.** Evidence is a monotonically increasing sequence
  of bounded records. Zeroing a counter after calibration could swallow a
  delayed connection from the calibration request itself; a watermark cannot.
* **Contiguous sequence numbers.** "The watermark did not advance" is also
  satisfied by a truncated or replaced file. Contiguity makes that visible.
* **Readiness is signalled by a FILE, not by accepting a connection.** A TCP
  health check would append a record of its own and be indistinguishable from a
  real provider call.
* **No payload is read or stored.** The sink accepts, records, and closes. It
  holds no credential and mounts nothing but its evidence directory.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path

EVIDENCE_DIR = Path(os.environ.get("VOSCUS_SINK_EVIDENCE_DIR", "/evidence"))
RECORD_FILE = EVIDENCE_DIR / "connections.jsonl"
READY_FILE = EVIDENCE_DIR / "sink.ready"

LISTEN_HOST = os.environ.get("VOSCUS_SINK_HOST", "0.0.0.0")  # nosec B104 - test sink
LISTEN_PORT = int(os.environ.get("VOSCUS_SINK_PORT", "443"))
BACKLOG = 32


def _append(sequence: int, peer: str) -> None:
    """Append one bounded record. No payload bytes are ever read or stored."""
    record = {
        "sequence": sequence,
        "observed_at": datetime.now(UTC).isoformat(),
        # The peer's port is deliberately dropped: only which container reached
        # the sink matters, and an ephemeral port is noise.
        "peer": peer,
    }
    with RECORD_FILE.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def _next_sequence() -> int:
    """Resume the sequence across a restart rather than restarting at zero."""
    if not RECORD_FILE.exists():
        return 0
    highest = 0
    with RECORD_FILE.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            highest = max(highest, int(json.loads(line)["sequence"]))
    return highest


def _serve(listener: socket.socket) -> None:
    sequence = _next_sequence()
    while True:
        try:
            connection, address = listener.accept()
        except OSError:
            return
        sequence += 1
        try:
            _append(sequence, str(address[0]))
        finally:
            connection.close()


def main() -> int:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    RECORD_FILE.touch(exist_ok=True)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listener.bind((LISTEN_HOST, LISTEN_PORT))
    except PermissionError:
        # Binding 443 requires either CAP_NET_BIND_SERVICE or a lowered
        # net.ipv4.ip_unprivileged_port_start. The fixture sets the sysctl so the
        # capability set can stay empty; say so loudly rather than dying quietly.
        print(
            "cannot bind a privileged port: set net.ipv4.ip_unprivileged_port_start=0",
            file=sys.stderr, flush=True,
        )
        return 2
    listener.listen(BACKLOG)

    worker = threading.Thread(target=_serve, args=(listener,), daemon=True)
    worker.start()

    # Readiness AFTER the listener is accepting, and via a file — probing the
    # port would record a connection and corrupt the evidence.
    READY_FILE.write_text(
        json.dumps({"port": LISTEN_PORT, "ready": True}, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({"sink": "outage-effect-sink-v1", "port": LISTEN_PORT},
                     sort_keys=True), flush=True)
    worker.join()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
