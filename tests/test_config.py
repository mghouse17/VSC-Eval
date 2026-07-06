"""Tests for runtime configuration parsing."""

import pytest

from voscus.config import Config, _int_from_env, _parse_agent_keys


def test_parse_agent_keys_accepts_comma_separated_pairs():
    assert _parse_agent_keys("agent-a=key-a, agent-b = key-b") == {
        "key-a": "agent-a",
        "key-b": "agent-b",
    }


def test_parse_agent_keys_accepts_empty_string():
    assert _parse_agent_keys("  ") == {}


def test_parse_agent_keys_last_duplicate_api_key_wins():
    assert _parse_agent_keys("agent-a=shared,agent-b=shared") == {"shared": "agent-b"}


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ("agent-a", "agent_id=api_key"),
        ("=key-a", "agent_id"),
        ("agent-a=", "api_key"),
    ],
)
def test_parse_agent_keys_rejects_malformed_pairs(raw, message):
    with pytest.raises(ValueError, match=message):
        _parse_agent_keys(raw)


def test_int_from_env_uses_default_when_absent(monkeypatch):
    monkeypatch.delenv("VOSCUS_TEST_INT", raising=False)

    assert _int_from_env("VOSCUS_TEST_INT", 42) == 42


def test_int_from_env_rejects_invalid_values(monkeypatch):
    monkeypatch.setenv("VOSCUS_TEST_INT", "not-an-int")

    with pytest.raises(ValueError):
        _int_from_env("VOSCUS_TEST_INT", 42)


def test_default_worker_count_is_one():
    assert Config.VOSCUS_WORKERS == 1


def test_worker_count_env_parses_int(monkeypatch):
    monkeypatch.setenv("VOSCUS_WORKERS", "3")
    assert _int_from_env("VOSCUS_WORKERS", 1) == 3
