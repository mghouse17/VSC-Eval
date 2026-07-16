"""Shared pytest fixtures for Voscus Core tests."""

import json
import os
from pathlib import Path

import pytest

ACTION_SCHEMA_PATH = Path("schemas/action.schema.json")


@pytest.fixture(scope="session")
def action_schema() -> dict:
    """Return the parsed JSON Schema for the universal action schema."""
    return json.loads(ACTION_SCHEMA_PATH.read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def _isolate_voscus_environment(request, monkeypatch):
    """Strip ambient VOSCUS_* environment variables from integration tests.

    Marker-gated: a no-op for every unmarked test, so existing suites are
    untouched. Integration tests compose CLI/app/config paths that read the
    process environment (VOSCUS_DB_PATH, VOSCUS_POLICY_PATH, ...) — they must
    start from a clean slate and set only what each test needs explicitly.
    """
    if request.node.get_closest_marker("integration") is not None:
        for key in [k for k in os.environ if k.startswith("VOSCUS_")]:
            monkeypatch.delenv(key, raising=False)
    yield
