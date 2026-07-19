"""Tests for the GitHub connector: normalization, validation, identity, provenance."""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from voscus.connectors.github import (
    GitHubConnector,
    InvalidGitHubEventError,
    MissingGitHubFieldError,
    UnsupportedGitHubEventError,
)
from voscus.engine.action_schema import Action
from voscus.engine.connector_observation import ConnectorObservation

FIXTURES = Path(__file__).parent / "fixtures" / "github"


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _connector() -> GitHubConnector:
    return GitHubConnector()


# ---------------------------------------------------------------------------
# Push
# ---------------------------------------------------------------------------


def test_normalize_push_maps_repository_to_target_system():
    action, observation = _connector().normalize_event("push", _load("push.json"))
    assert isinstance(action, Action)
    assert isinstance(observation, ConnectorObservation)
    assert action.target_system == "github"
    assert action.target_resource == "repo:octocat/hello-world"
    assert action.agent_id == "octocat"
    assert action.action_type == "code_write"
    assert action.execution_scope == "repository"
    assert observation.source == "github"


def test_normalize_push_maps_branch_to_context():
    action, _ = _connector().normalize_event("push", _load("push.json"))
    assert action.payload["ref"] == "refs/heads/main"
    assert action.payload["branch"] == "main"
    assert "main" in action.context.goal
    assert "octocat/hello-world" in action.context.goal
    # No production inference: environment is honest-unknown, never a deployment tier claim.
    assert action.context.environment == "unknown"


def test_normalize_push_extracts_changed_files_in_payload():
    action, _ = _connector().normalize_event("push", _load("push.json"))
    assert action.payload["files_changed"] == ["README.md", "services/api/main.py"]
    assert action.payload["modified_files"] == ["README.md", "services/api/main.py"]
    assert action.payload["added_files"] == []
    assert action.payload["removed_files"] == []
    assert action.payload["commit_count"] == 1
    assert action.payload["before_sha"] == "a" * 40
    assert action.payload["after_sha"] == "b" * 40


def test_normalize_push_files_observed_in_connector_observation():
    # TRUST BOUNDARY: risk-relevant file facts must cross into the observation,
    # not live only in untrusted action.payload.
    _, observation = _connector().normalize_event("push", _load("push.json"))
    assert observation.files_changed == ("README.md", "services/api/main.py")
    assert observation.target_files is None  # webhook reports observed changes, not intent
    assert observation.files_changed_complete is False  # webhook lists may be truncated
    assert observation.observed_at == datetime(2026, 7, 1, 12, 30, tzinfo=UTC)


def test_normalize_push_forced_maps_to_data_mutate_and_hard_difficulty():
    payload = _load("push.json")
    payload["forced"] = True
    action, observation = _connector().normalize_event("push", payload)
    assert action.action_type == "data_mutate"  # history rewrite is a data mutation
    assert action.reversibility.is_reversible is False
    assert action.reversibility.difficulty == "hard"
    assert action.payload["forced"] is True
    # Webhook proves the rewrite happened, not that recovery is impossible.
    assert observation.is_reversible is None


def test_normalize_push_preserves_is_default_branch_without_inferring_production():
    action, observation = _connector().normalize_event("push", _load("push.json"))
    # Observed fact preserved...
    assert action.payload["is_default_branch"] is True
    # ...but never converted into production authority.
    assert action.execution_scope == "repository"
    assert observation.environment is None


# ---------------------------------------------------------------------------
# Pull Request
# ---------------------------------------------------------------------------


def test_normalize_pull_request_opened_maps_to_code_write():
    action, observation = _connector().normalize_event(
        "pull_request", _load("pull_request_opened.json")
    )
    assert action.action_type == "code_write"
    assert action.payload["event_action"] == "opened"
    assert action.payload["pr_number"] == 42
    assert action.payload["merged"] is False
    assert action.payload["draft"] is False
    assert action.payload["author"] == "octocat"
    assert observation.is_reversible is None


def test_normalize_pull_request_merged_maps_to_data_mutate():
    action, _ = _connector().normalize_event(
        "pull_request", _load("pull_request_merged.json")
    )
    assert action.action_type == "data_mutate"
    assert action.payload["merged"] is True
    assert action.reversibility.difficulty == "medium"
    # sender (who closed it) is the acting agent; author is preserved separately
    assert action.agent_id == "hubot"
    assert action.payload["author"] == "octocat"


def test_normalize_pull_request_closed_without_merge_maps_to_governance_decision():
    action, _ = _connector().normalize_event(
        "pull_request", _load("pull_request_closed_no_merge.json")
    )
    assert action.action_type == "governance_decision"
    assert action.payload["merged"] is False


def test_normalize_pull_request_base_branch_in_context():
    action, _ = _connector().normalize_event(
        "pull_request", _load("pull_request_opened.json")
    )
    assert action.payload["base_branch"] == "main"
    assert action.payload["head_branch"] == "feature/x"
    assert action.payload["is_default_base"] is True
    # Preserved fact does not become a production claim.
    assert action.execution_scope == "repository"


def test_pull_request_without_file_enrichment_normalizes_successfully():
    # PR webhooks carry no file lists; the connector must not fabricate them.
    action, observation = _connector().normalize_event(
        "pull_request", _load("pull_request_opened.json")
    )
    assert observation.files_changed is None
    assert observation.files_changed_complete is None
    assert "files_changed" not in action.payload


# ---------------------------------------------------------------------------
# Create / Delete
# ---------------------------------------------------------------------------


def test_normalize_create_branch_maps_to_config_change():
    action, observation = _connector().normalize_event("create", _load("create_branch.json"))
    assert action.action_type == "config_change"
    assert action.payload["ref"] == "feature/new-thing"
    assert action.payload["ref_type"] == "branch"
    assert action.reversibility.difficulty == "medium"
    assert observation.is_reversible is None


def test_normalize_create_tag_preserves_ref_type_in_payload():
    action, _ = _connector().normalize_event("create", _load("create_tag.json"))
    assert action.payload["ref"] == "v1.2.3"
    assert action.payload["ref_type"] == "tag"
    # A tag is not evidence of a production release.
    assert action.execution_scope == "repository"
    assert action.context.environment == "unknown"


def test_normalize_delete_branch_maps_to_data_mutate_and_hard_difficulty():
    action, observation = _connector().normalize_event("delete", _load("delete_branch.json"))
    assert action.action_type == "data_mutate"
    assert action.reversibility.is_reversible is False
    assert action.reversibility.difficulty == "hard"
    # The webhook proves the ref is gone, not that recovery is impossible.
    assert observation.is_reversible is None


def test_normalize_delete_tag_marks_hard_difficulty():
    payload = _load("delete_branch.json")
    payload["ref"] = "v1.0.0"
    payload["ref_type"] = "tag"
    action, _ = _connector().normalize_event("delete", payload)
    assert action.action_type == "data_mutate"
    assert action.reversibility.difficulty == "hard"
    assert action.payload["ref_type"] == "tag"


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def test_unsupported_event_type_raises():
    for bad in ("deploy", "Push", "workflow_run", ""):
        with pytest.raises(UnsupportedGitHubEventError, match="Unsupported GitHub event"):
            _connector().normalize_event(bad, _load("push.json"))


def test_unsupported_pr_action_raises():
    payload = _load("pull_request_opened.json")
    payload["action"] = "labeled"
    with pytest.raises(UnsupportedGitHubEventError, match="labeled"):
        _connector().normalize_event("pull_request", payload)


def test_missing_repository_field_raises_controlled_error():
    payload = _load("push.json")
    del payload["repository"]["full_name"]
    with pytest.raises(MissingGitHubFieldError, match="repository.full_name"):
        _connector().normalize_event("push", payload)


def test_non_mapping_payload_raises_controlled_error():
    with pytest.raises(InvalidGitHubEventError, match="mapping"):
        _connector().normalize_event("push", ["not", "a", "mapping"])  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------


def test_token_not_exposed_in_repr_or_str():
    secret = "ghp_supersecrettoken12345"
    connector = GitHubConnector(token=secret)
    assert secret not in repr(connector)
    assert secret not in str(connector)
    assert "token=set" in repr(connector)
    assert repr(GitHubConnector()) == "GitHubConnector(token=not set)"


# ---------------------------------------------------------------------------
# Determinism / identity
# ---------------------------------------------------------------------------


def test_same_event_produces_same_normalized_action():
    connector = _connector()
    action1, obs1 = connector.normalize_event("push", _load("push.json"))
    action2, obs2 = connector.normalize_event("push", _load("push.json"))
    assert action1.id == action2.id
    assert action1.to_dict()["payload"] == action2.to_dict()["payload"]
    assert obs1.to_dict() == obs2.to_dict()


def test_stable_action_id_from_delivery_id():
    connector = _connector()
    action1, _ = connector.normalize_event(
        "push", _load("push.json"), delivery_id="delivery-abc-123"
    )
    action2, _ = connector.normalize_event(
        "push", _load("push.json"), delivery_id="delivery-other-456"
    )
    assert action1.id != action2.id  # identity follows the delivery, not just content


def test_repeated_delivery_produces_same_action_id():
    connector = _connector()
    action1, _ = connector.normalize_event(
        "push", _load("push.json"), delivery_id="delivery-abc-123"
    )
    action2, _ = connector.normalize_event(
        "push", _load("push.json"), delivery_id="delivery-abc-123"
    )
    assert action1.id == action2.id  # webhook retries do not create unrelated actions


def test_whitespace_padded_delivery_id_derives_same_action_id():
    connector = _connector()
    action1, _ = connector.normalize_event(
        "push", _load("push.json"), delivery_id="delivery-abc-123"
    )
    action2, _ = connector.normalize_event(
        "push", _load("push.json"), delivery_id="  delivery-abc-123  "
    )
    assert action1.id == action2.id


def test_different_pr_updates_produce_different_action_ids():
    connector = _connector()
    first = _load("pull_request_opened.json")
    first["action"] = "synchronize"

    second = copy.deepcopy(first)
    second["pull_request"]["head"]["sha"] = "f" * 40
    second["pull_request"]["updated_at"] = "2026-07-01T14:00:00Z"

    action1, _ = connector.normalize_event("pull_request", first)
    action2, _ = connector.normalize_event("pull_request", second)
    assert action1.id != action2.id  # two synchronize events on the same PR must not collide


def test_original_payload_is_not_mutated():
    payload = _load("push.json")
    snapshot = copy.deepcopy(payload)
    _connector().normalize_event("push", payload)
    assert payload == snapshot


# ---------------------------------------------------------------------------
# Robustness
# ---------------------------------------------------------------------------


def test_malformed_timestamp_raises_controlled_error():
    payload = _load("push.json")
    payload["head_commit"]["timestamp"] = "not-a-timestamp"
    with pytest.raises(InvalidGitHubEventError, match="ISO 8601"):
        _connector().normalize_event("push", payload)


def test_missing_head_commit_timestamp_yields_none_observed_at():
    payload = _load("push.json")
    del payload["head_commit"]["timestamp"]
    _, observation = _connector().normalize_event("push", payload)
    assert observation.observed_at is None


def test_push_changed_files_are_sorted_and_deduplicated():
    payload = _load("push.json")
    payload["commits"] = [
        {"added": ["z/new.py"], "modified": ["b/mod.py", "a/mod.py"], "removed": []},
        {"added": ["z/new.py"], "modified": ["a/mod.py"], "removed": ["c/gone.py"]},
    ]
    action, observation = _connector().normalize_event("push", payload)
    assert action.payload["files_changed"] == ["a/mod.py", "b/mod.py", "c/gone.py", "z/new.py"]
    assert action.payload["added_files"] == ["z/new.py"]
    assert action.payload["modified_files"] == ["a/mod.py", "b/mod.py"]
    assert action.payload["removed_files"] == ["c/gone.py"]
    assert observation.files_changed == ("a/mod.py", "b/mod.py", "c/gone.py", "z/new.py")


# ---------------------------------------------------------------------------
# Roles / provenance
# ---------------------------------------------------------------------------


def test_github_normalizer_does_not_invent_sender_roles():
    # A webhook proves sender identity, not repository role. Only authenticated
    # API enrichment may populate roles.
    for event_type, fixture in (
        ("push", "push.json"),
        ("pull_request", "pull_request_opened.json"),
        ("create", "create_branch.json"),
        ("delete", "delete_branch.json"),
    ):
        action, _ = _connector().normalize_event(event_type, _load(fixture))
        assert action.permissions.roles == (), f"{event_type} fabricated roles"


def test_normalizer_output_does_not_assign_facts_source():
    # Normalization establishes structure, not authenticated provenance.
    # facts_source stamping belongs to the verified webhook ingestion layer.
    action, observation = _connector().normalize_event("push", _load("push.json"))
    assert "facts_source" not in action.payload
    assert "facts_source" not in observation.to_dict()
    assert not hasattr(observation, "facts_source")


# ---------------------------------------------------------------------------
# from_env and delivery_id / normalizer robustness edges (Task 4.7)
# ---------------------------------------------------------------------------


def test_from_env_reads_github_token(monkeypatch):
    monkeypatch.setenv("VOSCUS_GITHUB_TOKEN", "fake-test-token")
    connector = GitHubConnector.from_env()
    assert isinstance(connector, GitHubConnector)
    # The token must never surface via repr/str, even when set.
    assert "fake-test-token" not in repr(connector)


def test_from_env_without_token(monkeypatch):
    monkeypatch.delenv("VOSCUS_GITHUB_TOKEN", raising=False)
    assert isinstance(GitHubConnector.from_env(), GitHubConnector)


@pytest.mark.parametrize(
    "delivery_id",
    [123, "", "   ", "x" * 257],
)
def test_normalize_event_rejects_invalid_delivery_id(delivery_id):
    with pytest.raises(InvalidGitHubEventError, match="delivery_id"):
        _connector().normalize_event("push", _load("push.json"), delivery_id=delivery_id)


def test_normalize_timestamp_non_string_raises():
    payload = _load("push.json")
    payload["head_commit"]["timestamp"] = 1234567890
    with pytest.raises(InvalidGitHubEventError, match="ISO 8601 string"):
        _connector().normalize_event("push", payload)


def test_normalize_timestamp_naive_raises():
    payload = _load("push.json")
    payload["head_commit"]["timestamp"] = "2026-07-01T12:30:00"  # no timezone
    with pytest.raises(InvalidGitHubEventError, match="timezone-aware"):
        _connector().normalize_event("push", payload)


def test_normalize_skips_non_mapping_commit_entries():
    payload = _load("push.json")
    payload["commits"] = [
        ["not", "a", "mapping"],  # skipped, not an error
        {"added": ["services/api/new.py"], "modified": [], "removed": []},
    ]
    action, _ = _connector().normalize_event("push", payload)
    assert action.payload["added_files"] == ["services/api/new.py"]


def test_normalize_skips_non_list_commit_file_fields():
    payload = _load("push.json")
    payload["commits"] = [{"added": "not-a-list", "modified": ["a.py"], "removed": []}]
    action, _ = _connector().normalize_event("push", payload)
    assert action.payload["added_files"] == []
    assert action.payload["modified_files"] == ["a.py"]


def test_normalize_rejects_non_list_commits():
    payload = _load("push.json")
    payload["commits"] = "not-a-list"
    with pytest.raises(InvalidGitHubEventError, match="commits"):
        _connector().normalize_event("push", payload)
