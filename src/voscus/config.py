"""Runtime configuration for Voscus Core."""

import os
from pathlib import Path


def _int_from_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    return int(raw)


class Config:
    """Default Flask configuration."""

    VOSCUS_ENV = os.getenv("VOSCUS_ENV", "local")
    VOSCUS_API_KEY = os.getenv("VOSCUS_API_KEY")
    VOSCUS_POLICY_PATH = os.getenv("VOSCUS_POLICY_PATH", str(Path("policies/default.yaml")))
    MAX_CONTENT_LENGTH = _int_from_env("VOSCUS_MAX_CONTENT_LENGTH", 1_048_576)
    JSON_SORT_KEYS = False
