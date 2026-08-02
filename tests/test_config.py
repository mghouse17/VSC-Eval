"""Tests for runtime configuration parsing."""

import pytest

from voscus.config import Config, _int_from_env, _parse_agent_keys, _secret_from_env


def test_parse_agent_keys_accepts_comma_separated_pairs():
    assert _parse_agent_keys("agent-a=key-a, agent-b = key-b") == {
        "key-a": "agent-a",
        "key-b": "agent-b",
    }


def test_parse_agent_keys_accepts_empty_string():
    assert _parse_agent_keys("  ") == {}


def test_parse_agent_keys_last_duplicate_api_key_wins():
    assert _parse_agent_keys("agent-a=shared,agent-b=shared") == {"shared": "agent-b"}


def test_parse_agent_keys_accepts_sha256_verifier():
    verifier = "sha256:" + "a" * 64
    assert _parse_agent_keys(f"agent-a={verifier}") == {verifier: "agent-a"}


def test_parse_agent_keys_rejects_malformed_sha256_verifier():
    with pytest.raises(ValueError, match="SHA-256"):
        _parse_agent_keys("agent-a=sha256:not-a-digest")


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


def test_secret_from_env_reads_bounded_absolute_file(monkeypatch, tmp_path):
    secret = tmp_path / "agent-key"
    secret.write_text("contained-secret\n", encoding="utf-8")
    monkeypatch.delenv("VOSCUS_TEST_SECRET", raising=False)
    monkeypatch.setenv("VOSCUS_TEST_SECRET_FILE", str(secret.resolve()))
    assert _secret_from_env("VOSCUS_TEST_SECRET") == "contained-secret"


def test_secret_from_env_rejects_ambiguous_direct_and_file(monkeypatch, tmp_path):
    secret = tmp_path / "agent-key"
    secret.write_text("file-secret", encoding="utf-8")
    monkeypatch.setenv("VOSCUS_TEST_SECRET", "direct-secret")
    monkeypatch.setenv("VOSCUS_TEST_SECRET_FILE", str(secret.resolve()))
    with pytest.raises(ValueError, match="only one"):
        _secret_from_env("VOSCUS_TEST_SECRET")


def test_secret_from_env_rejects_relative_path(monkeypatch):
    monkeypatch.delenv("VOSCUS_TEST_SECRET", raising=False)
    monkeypatch.setenv("VOSCUS_TEST_SECRET_FILE", "relative.secret")
    with pytest.raises(ValueError, match="absolute"):
        _secret_from_env("VOSCUS_TEST_SECRET")


# ---------------------------------------------------------------------------
# Edge cases (Task 4.7)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("var", ["VOSCUS_WORKERS", "VOSCUS_MAX_CONTENT_LENGTH"])
def test_invalid_int_env_fails_cleanly_at_import(var):
    """A non-integer int-typed env var must fail loudly when Config is imported.

    Config evaluates these at class-definition (import) time, so the failure
    surfaces as a ValueError during ``import voscus.config``. Uses a subprocess
    (never an in-process importlib.reload) so the process-wide Config singleton
    other tests rely on is never rebound underneath them.
    """
    import os
    import subprocess
    import sys

    env = dict(os.environ)
    env["PYTHONPATH"] = "src"
    env[var] = "not-an-int"

    result = subprocess.run(
        [sys.executable, "-c", "import voscus.config"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        # All three handles must be redirected: an inherited handle under
        # pytest capture fails Windows handle duplication (see
        # tests/subprocess_support.py).
        stdin=subprocess.DEVNULL,
    )
    assert result.returncode != 0
    assert "ValueError" in result.stderr
