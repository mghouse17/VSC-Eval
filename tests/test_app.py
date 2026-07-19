"""Tests for the application factory."""

import pytest

from voscus.app import create_app
from voscus.config import Config


class _BaseTestConfig(Config):
    TESTING = True
    VOSCUS_DB_PATH = ":memory:"
    VOSCUS_POLICY_PATH = "policies/examples.yaml"
    VOSCUS_ADMIN_KEY = "test-admin"
    VOSCUS_AGENT_KEYS = {"test-key": "test-agent"}


def test_create_app_allows_single_worker():
    class SingleWorkerConfig(_BaseTestConfig):
        VOSCUS_WORKERS = 1

    app = create_app(SingleWorkerConfig)
    assert app is not None


def test_create_app_rejects_multi_worker_config():
    class MultiWorkerConfig(_BaseTestConfig):
        VOSCUS_WORKERS = 2

    with pytest.raises(RuntimeError, match="single-worker"):
        create_app(MultiWorkerConfig)


def test_create_app_rejects_zero_workers():
    class ZeroWorkerConfig(_BaseTestConfig):
        VOSCUS_WORKERS = 0

    with pytest.raises(RuntimeError, match="at least 1"):
        create_app(ZeroWorkerConfig)


# ---------------------------------------------------------------------------
# Edge cases (Task 4.7)
# ---------------------------------------------------------------------------


def test_create_app_creates_missing_db_parent_dir(tmp_path):
    """A VOSCUS_DB_PATH whose parent directory does not yet exist is created."""
    db_path = tmp_path / "nested" / "sub" / "voscus.db"
    assert not db_path.parent.exists()

    class NestedDbConfig(_BaseTestConfig):
        VOSCUS_DB_PATH = str(db_path)

    app = create_app(NestedDbConfig)
    assert app is not None
    assert db_path.parent.is_dir()
    assert db_path.exists()


def test_python_m_voscus_entrypoint_exits(monkeypatch, capsys):
    """`python -m voscus --help` runs __main__ and exits via sys.exit(main())."""
    import runpy
    import sys

    monkeypatch.setattr(sys, "argv", ["voscus", "--help"])
    with pytest.raises(SystemExit):
        runpy.run_module("voscus", run_name="__main__")
    out = capsys.readouterr().out
    assert "usage" in out.lower()


def test_import_main_module_does_not_run_cli():
    """Importing (not running) __main__ must not execute the CLI entrypoint."""
    import importlib

    module = importlib.import_module("voscus.__main__")
    assert hasattr(module, "main")
