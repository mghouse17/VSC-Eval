"""Deterministic JSON serialization for Voscus Core persistence."""

from __future__ import annotations

import json
from typing import Any


def dumps_json(obj: Any) -> str:
    """Serialize obj to compact, sort-keyed JSON. Deterministic across calls."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))
