"""Run the crash-matrix server in its own OS process.

The pre-dispatch window needs a server the parent can watch die. Everything the
process needs is passed on argv so the child composes the *same* application the
in-process harness composes — same routes, same policy, same file-backed provider
state — and nothing about the crash depends on test-only code paths inside the
gateway.

Invoked as ``python -m tests.github_crash_matrix_server``.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from werkzeug.serving import make_server

from tests.github_crash_matrix_support import build_app


def main(argv: list[str] | None = None) -> int:
    """Serve until killed, reporting the chosen port through a file."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True)
    parser.add_argument("--provider-root", required=True)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--port-file", required=True)
    parser.add_argument("--lose-terminal-response", action="store_true")
    args = parser.parse_args(argv)

    app = build_app(
        Path(args.database), Path(args.provider_root), Path(args.workspace),
        lose_terminal_response=args.lose_terminal_response,
    )
    # threaded=False keeps the single SQLite connection on its creating thread,
    # matching the production-shaped rehearsal server.
    server = make_server("127.0.0.1", 0, app, threaded=False)
    port_file = Path(args.port_file)
    temporary = port_file.with_suffix(".tmp")
    temporary.write_text(str(server.server_port), encoding="utf-8")
    temporary.replace(port_file)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
