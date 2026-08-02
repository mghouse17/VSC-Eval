#!/usr/bin/env python3
"""Minimal non-interactive Git HTTPS credential helper for the transport role."""

from __future__ import annotations

import os
from pathlib import Path
import sys

_MAX_TOKEN_BYTES = 65_536


def main() -> int:  # pylint: disable=too-many-return-statements
    """Answer only Git's username/password prompts from a bounded secret file."""
    if len(sys.argv) != 2:
        return 2
    prompt = sys.argv[1].lower()
    if "username" in prompt:
        print("x-access-token")
        return 0
    if "password" not in prompt:
        return 2

    raw_path = os.environ.get("VOSCUS_GIT_HTTPS_TOKEN_FILE", "")
    path = Path(raw_path)
    if not raw_path or not path.is_absolute() or path.is_symlink() or not path.is_file():
        return 2
    if path.stat().st_size > _MAX_TOKEN_BYTES:
        return 2
    try:
        token = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return 2
    if not token or "\x00" in token or "\n" in token or "\r" in token:
        return 2
    print(token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
