"""Enables `python -m voscus <command>`."""

import sys

from voscus.cli import main

if __name__ == "__main__":
    sys.exit(main())
