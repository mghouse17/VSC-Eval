"""Centralized sensitivity classifier tests."""

from __future__ import annotations

import pytest

from voscus.guarded_files.models import SensitivityCategory
from voscus.guarded_files.sensitivity import classify
from tests.guarded_files_support import make_config


@pytest.fixture(name="cfg")
def _cfg(tmp_path):
    return make_config(tmp_path)


@pytest.mark.parametrize(
    ("path", "category", "is_secret"),
    [
        (".env", SensitivityCategory.CREDENTIAL, True),
        (".env.local", SensitivityCategory.CREDENTIAL, True),
        ("config/.env.production", SensitivityCategory.CREDENTIAL, True),
        ("credentials.json", SensitivityCategory.CREDENTIAL, True),
        ("service-account-key.json", SensitivityCategory.CREDENTIAL, True),
        ("deploy/server.pem", SensitivityCategory.PRIVATE_KEY, True),
        ("keys/app.key", SensitivityCategory.PRIVATE_KEY, True),
        (".ssh/id_rsa", SensitivityCategory.PRIVATE_KEY, True),
        ("home/.ssh/id_ed25519", SensitivityCategory.PRIVATE_KEY, True),
        (".aws/credentials", SensitivityCategory.AUTH_CONFIG, True),
        ("kubeconfig", SensitivityCategory.AUTH_CONFIG, True),
        ("policies/default.yaml", SensitivityCategory.POLICY, False),
        ("data/voscus.db", SensitivityCategory.DATABASE, False),
        (".git/config", SensitivityCategory.VERSION_CONTROL, False),
        (".voscus/quarantine/x", SensitivityCategory.VOSCUS_STATE, False),
    ],
)
def test_sensitive_paths(cfg, path, category, is_secret):
    result = classify(path, cfg)
    assert result.sensitive is True
    assert result.category is category
    assert result.is_secret is is_secret


def test_normal_source_not_sensitive(cfg):
    result = classify("src/app/main.py", cfg)
    assert result.sensitive is False
    assert result.category is None
    assert result.is_secret is False


def test_none_path_not_sensitive(cfg):
    assert classify(None, cfg).sensitive is False
    assert classify(".", cfg).sensitive is False


def test_mixed_case_env_detected(cfg):
    # Case-insensitive matching (fail-closed) treats .ENV like .env.
    result = classify("config/.ENV", cfg)
    assert result.sensitive is True
    assert result.category is SensitivityCategory.CREDENTIAL


def test_configured_protected_path(tmp_path):
    cfg = make_config(tmp_path, protected_paths=("secret_area",))
    result = classify("secret_area/data.txt", cfg)
    assert result.sensitive is True
    assert result.matched_rule == "configured-protected-path"
