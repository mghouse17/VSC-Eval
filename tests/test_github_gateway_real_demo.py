"""Offline tests for the real GitHub gateway demo wrapper and safety gates."""

from __future__ import annotations

import importlib.util
import sqlite3
import sys
from pathlib import Path

import pytest

from voscus.db.store import connect_db, initialize_db
from voscus.transport import HttpRequest, HttpResponse

_SCRIPT = Path(__file__).resolve().parents[1] / "examples" / "github_gateway_real_demo.py"
_SPEC = importlib.util.spec_from_file_location("github_gateway_real_demo", _SCRIPT)
assert _SPEC and _SPEC.loader
demo = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = demo
_SPEC.loader.exec_module(demo)


def environment(**overrides: str) -> dict[str, str]:
    values = {
        "VOSCUS_DEMO_GITHUB_OWNER": "octocat",
        "VOSCUS_DEMO_GITHUB_REPOSITORY": demo.DEFAULT_REPOSITORY,
        "VOSCUS_GITHUB_TOKEN": "secret-test-token",
        "VOSCUS_GITHUB_ALLOWED_REPOSITORIES": (
            f"octocat/{demo.DEFAULT_REPOSITORY}"
        ),
        "VOSCUS_GITHUB_PROTECTED_BRANCHES": "main",
    }
    values.update(overrides)
    return values


def config(**overrides: str):
    return demo.DemoConfig.from_environment(environment(**overrides))


def test_environment_requires_token_allowlist_and_protected_main():
    for updates, message in (
        ({"VOSCUS_GITHUB_TOKEN": ""}, "VOSCUS_GITHUB_TOKEN"),
        ({"VOSCUS_GITHUB_ALLOWED_REPOSITORIES": "octocat/other"}, "ALLOWED"),
        ({"VOSCUS_GITHUB_PROTECTED_BRANCHES": "develop"}, "main"),
    ):
        with pytest.raises(demo.DemoSafetyError, match=message):
            demo.DemoConfig.from_environment(environment(**updates))


def test_environment_is_public_demo_only_and_validates_operator_override():
    with pytest.raises(demo.DemoSafetyError, match="must be"):
        config(VOSCUS_DEMO_GITHUB_REPOSITORY="existing-private-project")
    with pytest.raises(demo.DemoSafetyError, match="approve or reject"):
        config(VOSCUS_DEMO_OPERATOR_ACTION="approved")
    assert config(VOSCUS_DEMO_OPERATOR_ACTION="reject").operator_action == "reject"


def test_creation_confirmation_prints_exact_summary_and_requires_exact_phrase():
    cfg = config()
    lines: list[str] = []
    reporter = demo.SafeReporter(cfg.token, output=lines.append)
    demo.require_creation_confirmation(
        cfg, reporter, input_fn=lambda _prompt: demo.CREATE_CONFIRMATION
    )
    assert lines == [
        "Owner: octocat",
        f"Repository: {demo.DEFAULT_REPOSITORY}",
        "Visibility: public",
        "Purpose: disposable Voscus GitHub Gateway demonstration",
    ]
    with pytest.raises(demo.DemoSafetyError, match="not explicitly confirmed"):
        demo.require_creation_confirmation(
            cfg, demo.SafeReporter(cfg.token, output=lambda _line: None),
            input_fn=lambda _prompt: "yes",
        )


def test_safe_reporter_refuses_token_and_canonical_url_rejects_other_hosts():
    reporter = demo.SafeReporter("top-secret", output=lambda _line: None)
    reporter.emit("safe")
    with pytest.raises(demo.DemoSafetyError, match="containing"):
        reporter.emit("value=top-secret")
    expected = (
        f"https://github.com/octocat/{demo.DEFAULT_REPOSITORY}/pull/7"
    )
    assert demo.canonical_pr_url(
        "octocat", demo.DEFAULT_REPOSITORY, 7, expected + "?ignored=1"
    ) == expected
    with pytest.raises(demo.DemoSafetyError, match="unexpected"):
        demo.canonical_pr_url(
            "octocat", demo.DEFAULT_REPOSITORY, 7,
            f"https://evil.test/octocat/{demo.DEFAULT_REPOSITORY}/pull/7",
        )


def test_branch_protection_match_is_exact_for_demo_requirements():
    protection = {
        "required_pull_request_reviews": {"required_approving_review_count": 0},
        "enforce_admins": {"enabled": True},
        "allow_force_pushes": {"enabled": False},
        "allow_deletions": {"enabled": False},
        "required_status_checks": None,
    }
    assert demo._protection_matches(protection)  # pylint: disable=protected-access
    protection["allow_force_pushes"] = {"enabled": True}
    assert not demo._protection_matches(protection)  # pylint: disable=protected-access


class FakeSetupGh:
    def __init__(self) -> None:
        self.created: list[str] = []
        self.api_calls: list[tuple[str, str, object]] = []

    def create_public_repository(self, full_name: str) -> None:
        self.created.append(full_name)

    def json(self, endpoint: str, *, method="GET", payload=None, allow_404=False):
        del allow_404
        self.api_calls.append((endpoint, method, payload))
        return {}


def test_setup_reuses_matching_merged_state_without_mutation(monkeypatch):
    cfg = config()
    state = demo.RemoteState(
        exists=True,
        topics_ready=True,
        main_sha="main",
        main_paths=frozenset({demo.README_PATH, demo.DEMO_PATH}),
        feature_sha="feature",
        feature_paths=frozenset({demo.README_PATH, demo.DEMO_PATH}),
        feature_content_matches=True,
        protection_ready=True,
        pull_request={"number": 1, "merged_at": "now"},
    )
    monkeypatch.setattr(demo, "inspect_remote_state", lambda _gh, _cfg: state)
    gh = FakeSetupGh()
    result = demo.ensure_repository_setup(
        gh, cfg, demo.SafeReporter(cfg.token, output=lambda _line: None),
        input_fn=lambda _prompt: pytest.fail("creation prompt was unexpected"),
    )
    assert result.merged
    assert gh.created == []
    assert gh.api_calls == []


def test_setup_creation_requires_confirmation_then_reinspects(monkeypatch):
    cfg = config()
    ready = demo.RemoteState(
        exists=True,
        topics_ready=True,
        main_sha="main",
        main_paths=frozenset({demo.README_PATH}),
        feature_sha="feature",
        feature_paths=frozenset({demo.README_PATH, demo.DEMO_PATH}),
        feature_content_matches=True,
        protection_ready=True,
    )
    states = iter([demo.RemoteState(exists=False), ready])
    monkeypatch.setattr(demo, "inspect_remote_state", lambda _gh, _cfg: next(states))
    gh = FakeSetupGh()
    demo.ensure_repository_setup(
        gh, cfg, demo.SafeReporter(cfg.token, output=lambda _line: None),
        input_fn=lambda _prompt: demo.CREATE_CONFIRMATION,
    )
    assert gh.created == [cfg.full_name]


class UnderlyingTransport:
    def __init__(self) -> None:
        self.closed = 0

    def send(self, _request: HttpRequest) -> HttpResponse:
        return HttpResponse(status_code=200, headers={}, body=b"{}")

    def close(self) -> None:
        self.closed += 1


def test_recording_transport_keeps_only_method_path_and_closes_once():
    underlying = UnderlyingTransport()
    transport = demo.RecordingTransport(underlying)
    transport.send(
        HttpRequest(
            method="PUT",
            url="https://api.github.com/repos/octocat/demo/pulls/1/merge?x=secret",
            headers={"Authorization": "Bearer secret"},
            body=b'{"secret":true}',
        )
    )
    assert transport.calls == [("PUT", "/repos/octocat/demo/pulls/1/merge")]
    assert transport.count("PUT", "/pulls/1/merge") == 1
    transport.close()
    assert underlying.closed == 1
    with pytest.raises(demo.DemoSafetyError, match="more than once"):
        transport.close()


def test_database_secret_scan_covers_text_and_blob_values():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE sample (text_value TEXT, blob_value BLOB)")
    conn.execute("INSERT INTO sample VALUES (?, ?)", ("safe", b"also-safe"))
    assert not demo.database_contains_secret(conn, "secret")
    conn.execute("INSERT INTO sample VALUES (?, ?)", ("has-secret", b"safe"))
    assert demo.database_contains_secret(conn, "secret")
    conn.close()


def test_persisted_observation_must_identify_protected_merge():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE actions (action_id TEXT, payload_json TEXT)")
    conn.execute(
        "INSERT INTO actions VALUES (?, ?)",
        (
            "action-1",
            '{"observed":{"operation":"merge_pull_request","protected_base":true}}',
        ),
    )
    demo._assert_trusted_protected_base(conn, "action-1")  # pylint: disable=protected-access
    conn.execute(
        "INSERT INTO actions VALUES (?, ?)",
        (
            "action-2",
            '{"observed":{"operation":"merge_pull_request","protected_base":false}}',
        ),
    )
    with pytest.raises(demo.DemoSafetyError, match="protected main"):
        demo._assert_trusted_protected_base(  # pylint: disable=protected-access
            conn, "action-2"
        )
    conn.close()


def test_approve_scenario_requires_persisted_rejection_before_gateway_call():
    cfg = config(VOSCUS_DEMO_OPERATOR_ACTION="approve")
    conn = connect_db(":memory:")
    initialize_db(conn)
    transport = demo.RecordingTransport(UnderlyingTransport())
    pr = {"number": 3, "head": {"sha": "abc"}}
    with pytest.raises(demo.DemoSafetyError, match="prior rejection"):
        demo._run_approved_merge(  # pylint: disable=protected-access
            object(), cfg, conn, transport, pr,
            demo.SafeReporter(cfg.token, output=lambda _line: None),
            configured_action="approve",
        )
    conn.close()


def test_deterministic_keys_are_stable_and_scenario_specific():
    cfg = config()
    first = demo.deterministic_key(cfg, "create-pr", "abc")
    assert first == demo.deterministic_key(cfg, "create-pr", "abc")
    assert first != demo.deterministic_key(cfg, "merge-reject", "abc")
