"""Start the real Voscus Flask app on a loopback port for a benchmark run.

The app is created inside the server thread and served single-threaded, so the
one SQLite connection is only ever used by the thread that opened it — the same
arrangement as the shipped single-worker gunicorn deployment.
"""

from __future__ import annotations

import logging
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from werkzeug.serving import make_server

from voscus.app import create_app
from voscus.config import Config

AGENT_KEY = "benchmark-agent-key-0123456789"
AGENT_ID = "benchmark-agent"
OPERATOR_KEY = "benchmark-operator-key-0123456789"
OPERATOR_ID = "benchmark-operator"
PROJECT = "benchmark-project"


@dataclass
class LiveServer:
    """A running server plus the paths a benchmark needs to inspect."""

    base_url: str
    db_path: Path
    workspace: Path
    app: Any
    _server: Any

    def stop(self) -> None:
        """Shut the server down and close its database connection."""
        self._server.shutdown()
        self.app.config["VOSCUS_DB_SERVICE"].close()


def start(root: Path | None = None) -> LiveServer:
    """Start a fresh server with an empty database and workspace under ``root``."""
    root = Path(root or tempfile.mkdtemp(prefix="voscus-bench-"))
    workspace = root / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    db_path = root / "voscus.db"

    class BenchmarkConfig(Config):  # pylint: disable=too-few-public-methods
        """Server-owned configuration for the benchmark run."""

        VOSCUS_DB_PATH = str(db_path)
        VOSCUS_AGENT_KEYS = {AGENT_KEY: AGENT_ID}
        VOSCUS_OPERATOR_KEYS = {OPERATOR_KEY: OPERATOR_ID}
        VOSCUS_WORKSPACE_ROOT = str(workspace)

    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    holder: dict[str, Any] = {}
    ready = threading.Event()

    def serve() -> None:
        try:
            holder["app"] = create_app(BenchmarkConfig)
            holder["server"] = make_server("127.0.0.1", 0, holder["app"])
        except Exception as exc:  # pylint: disable=broad-exception-caught  # re-raised below
            holder["error"] = exc
            ready.set()
            return
        ready.set()
        holder["server"].serve_forever()

    threading.Thread(target=serve, daemon=True, name="voscus-benchmark").start()
    ready.wait()
    if "error" in holder:
        raise RuntimeError("benchmark server failed to start") from holder["error"]
    return LiveServer(
        base_url=f"http://127.0.0.1:{holder['server'].port}",
        db_path=db_path, workspace=workspace,
        app=holder["app"], _server=holder["server"],
    )
