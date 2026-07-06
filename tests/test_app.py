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
