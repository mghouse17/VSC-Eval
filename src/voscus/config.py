"""Runtime configuration for Voscus Core."""

import os
from pathlib import Path


def _int_from_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    return int(raw)


def _parse_agent_keys(raw: str) -> dict[str, str]:
    """Parse 'agent_id=api_key,...' env string into {api_key: agent_id} dict."""
    result: dict[str, str] = {}
    if not raw.strip():
        return result
    for pair in raw.split(","):
        pair = pair.strip()
        if "=" not in pair:
            continue
        agent_id, _, api_key = pair.partition("=")
        agent_id = agent_id.strip()
        api_key = api_key.strip()
        if agent_id and api_key:
            result[api_key] = agent_id
    return result


class Config:
    """Default Flask configuration."""

    VOSCUS_ENV = os.getenv("VOSCUS_ENV", "local")
    VOSCUS_ADMIN_KEY = os.getenv("VOSCUS_ADMIN_KEY")
    VOSCUS_AGENT_KEYS: dict[str, str] = _parse_agent_keys(
        os.getenv("VOSCUS_AGENT_KEYS", "")
    )
    VOSCUS_POLICY_PATH = os.getenv("VOSCUS_POLICY_PATH", str(Path("policies/default.yaml")))
    MAX_CONTENT_LENGTH = _int_from_env("VOSCUS_MAX_CONTENT_LENGTH", 1_048_576)
    JSON_SORT_KEYS = False
