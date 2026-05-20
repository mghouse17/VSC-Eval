"""Shared pytest fixtures for Voscus Core tests."""

import json
from pathlib import Path

import pytest

ACTION_SCHEMA_PATH = Path("schemas/action.schema.json")


@pytest.fixture(scope="session")
def action_schema() -> dict:
    """Return the parsed JSON Schema for the universal action schema."""
    return json.loads(ACTION_SCHEMA_PATH.read_text(encoding="utf-8"))
