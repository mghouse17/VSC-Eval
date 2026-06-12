"""Tests for the versioned in-memory policy provider."""

from voscus.policy_provider import PolicyProvider


def _write_policy(path, *, name: str, version: str = "2026.06.12") -> None:
    path.write_text(
        "\n".join(
            [
                'schema_version: "0.2.0"',
                f'policy_version: "{version}"',
                f'name: "{name}"',
                'source: "test"',
            ]
        ),
        encoding="utf-8",
    )


def test_policy_provider_from_file_creates_initial_snapshot(tmp_path):
    policy_path = tmp_path / "policy.yaml"
    _write_policy(policy_path, name="initial-policy")

    provider = PolicyProvider.from_file(policy_path)
    snapshot = provider.snapshot()

    assert snapshot.policy_set.name == "initial-policy"
    assert snapshot.version == 1
    assert snapshot.last_loaded_at is not None
    assert snapshot.last_load_duration_ms >= 0.0


def test_policy_provider_reload_replaces_policy_and_increments_version(tmp_path):
    policy_path = tmp_path / "policy.yaml"
    _write_policy(policy_path, name="initial-policy")
    provider = PolicyProvider.from_file(policy_path)
    _write_policy(policy_path, name="reloaded-policy")

    policy = provider.reload()
    snapshot = provider.snapshot()

    assert policy.name == "reloaded-policy"
    assert snapshot.policy_set.name == "reloaded-policy"
    assert snapshot.version == 2
    assert snapshot.last_load_duration_ms >= 0.0


def test_policy_provider_failed_reload_preserves_snapshot(tmp_path):
    policy_path = tmp_path / "policy.yaml"
    _write_policy(policy_path, name="initial-policy")
    provider = PolicyProvider.from_file(policy_path)
    before = provider.snapshot()
    policy_path.write_text("not: valid policy\n", encoding="utf-8")

    try:
        provider.reload()
    except ValueError:
        pass

    after = provider.snapshot()

    assert after == before


def test_policy_provider_get_returns_current_policy(tmp_path):
    policy_path = tmp_path / "policy.yaml"
    _write_policy(policy_path, name="initial-policy")

    provider = PolicyProvider.from_file(policy_path)

    assert provider.get().name == "initial-policy"
