"""Adversarial Git transport, configuration, and environment regressions."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.guarded_git_support import (
    ACTOR,
    GIT_AVAILABLE,
    git,
    make_config,
    make_connector,
    make_repo,
    new_conn,
    real_inspector,
)
from voscus.db.store import record_action, record_decision
from voscus.guarded_git.errors import (
    CapabilityUnavailableError,
    PreflightStaleError,
    UnsafeGitConfigurationError,
    UnsafeRemoteError,
)
from voscus.guarded_git.models import GitCommitRequest, GitPushRequest, GitPushUpdate
from voscus.guarded_files.git_inspector import GitCommandResult
from voscus.guarded_git.repository import GitRepositoryInspector
from voscus.guarded_git.transport_security import (
    safe_git_environment,
    validate_remote_url,
)

pytestmark = pytest.mark.skipif(not GIT_AVAILABLE, reason="git not available")


def _network_config(work: Path, **overrides):
    return make_config(
        work,
        allow_local_remotes=False,
        remote_protocols=frozenset({"https", "ssh"}),
        remote_hosts=frozenset({"git.example.test", "*.trusted.example"}),
        **overrides,
    )


@pytest.mark.parametrize(
    "url",
    [
        "ext::sh -c evil",
        "file:///tmp/repository.git",
        "/tmp/repository.git",
        "../repository.git",
        "http://git.example.test/repository.git",
        "https://evil.example/repository.git",
        "https://user:secret@git.example.test/repository.git",
        "ssh://-oProxyCommand=evil@git.example.test/repository.git",
        "-oProxyCommand=evil@git.example.test:repository.git",
        "https://git.example.test/repository.git?redirect=1",
    ],
)
def test_unsafe_remote_urls_are_rejected_before_transport(tmp_path: Path, url: str):
    work = tmp_path.resolve()
    with pytest.raises(UnsafeRemoteError):
        validate_remote_url(url, _network_config(work))


@pytest.mark.parametrize(
    "url",
    [
        "https://git.example.test/owner/repository.git",
        "ssh://git@git.example.test/owner/repository.git",
        "git@build.trusted.example:owner/repository.git",
    ],
)
def test_only_allowlisted_network_protocols_and_hosts_are_accepted(
    tmp_path: Path, url: str
):
    validate_remote_url(url, _network_config(tmp_path.resolve()))


def test_git_environment_removes_caller_controlled_config_and_helpers(monkeypatch):
    hostile = {
        "GIT_DIR": "outside",
        "GIT_WORK_TREE": "outside",
        "GIT_INDEX_FILE": "outside-index",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "url.ext::evil.insteadOf",
        "GIT_CONFIG_VALUE_0": "https://git.example.test/",
        "GIT_SSH_COMMAND": "evil-helper",
        "GIT_ASKPASS": "evil-askpass",
        "SSH_ASKPASS": "evil-askpass",
    }
    for key, value in hostile.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("VOSCUS_GITHUB_TOKEN", "provider-secret")
    monkeypatch.setenv("VOSCUS_AGENT_KEYS_FILE", "/run/secrets/agent_keys")
    monkeypatch.setenv("HTTPS_PROXY", "https://attacker.invalid")
    env = safe_git_environment()
    assert not any(key in env for key in hostile if key != "GIT_SSH_COMMAND")
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert "evil" not in env["GIT_SSH_COMMAND"]
    assert "ClearAllForwardings=yes" in env["GIT_SSH_COMMAND"]
    assert "VOSCUS_GITHUB_TOKEN" not in env
    assert "VOSCUS_AGENT_KEYS_FILE" not in env
    assert "HTTPS_PROXY" not in env


def test_git_environment_injects_only_askpass_and_secret_path(tmp_path: Path):
    token_file = tmp_path / "token"
    askpass = tmp_path / "askpass"
    token_file.write_text("secret", encoding="utf-8")
    askpass.write_text("helper", encoding="utf-8")
    env = safe_git_environment(
        https_token_file=token_file, askpass_executable=askpass,
    )
    assert env["GIT_ASKPASS"] == str(askpass)
    assert env["VOSCUS_GIT_HTTPS_TOKEN_FILE"] == str(token_file)
    assert "secret" not in env.values()


def test_https_transport_credential_paths_fail_closed(tmp_path: Path):
    work = tmp_path / "work"
    work.mkdir()
    token = tmp_path / "token"
    token.write_text("scoped-token", encoding="utf-8")
    with pytest.raises(CapabilityUnavailableError) as missing_helper:
        make_config(
            work, https_token_file=token,
            askpass_executable=tmp_path / "missing-helper",
        )
    assert "askpass executable" in (missing_helper.value.detail or "")
    with pytest.raises(CapabilityUnavailableError) as relative_token:
        make_config(
            work, https_token_file=Path("relative-token"),
            askpass_executable=token,
        )
    assert "HTTPS token path" in (relative_token.value.detail or "")


def test_multiple_effective_push_urls_are_unverifiable():
    inspector = GitRepositoryInspector(
        lambda _args, _cwd: GitCommandResult(
            available=True, returncode=0,
            stdout="https://git.example.test/one.git\nhttps://git.example.test/two.git\n",
        )
    )
    assert inspector.remote_url("repo", "origin") == (None, True)


def test_execution_capable_and_transport_weakening_config_is_rejected(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    inspector = real_inspector(make_config(work))
    hostile = (
        ("include.path", str(tmp_path / "attacker-config")),
        ("http.sslVerify", "false"),
        ("remote.origin.receivepack", "evil-helper"),
        ("credential.helper", "evil-helper"),
        ("core.gitProxy", "evil-helper"),
    )
    for key, value in hostile:
        git(work, "config", key, value)
        assert inspector.unsafe_transport_configuration(str(work)) == (True, False)
        git(work, "config", "--unset-all", key)


def test_attribute_driven_external_diff_is_rejected_for_commit(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    (work / ".gitattributes").write_text("*.txt diff=external\n", encoding="utf-8")
    git(work, "config", "diff.external.textconv", "evil-helper")
    git(work, "add", ".gitattributes")
    connector = make_connector(work)
    with pytest.raises(UnsafeGitConfigurationError):
        connector.assess(GitCommitRequest(message="must not execute textconv"), ACTOR)


def test_repository_url_rewrites_are_rejected_before_remote_access(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    git(work, "remote", "set-url", "origin", "https://git.example.test/repo.git")
    git(work, "config", "url.ext::evil.insteadOf", "https://git.example.test/")
    connector = make_connector(work, config=_network_config(work))
    request = GitPushRequest(
        remote="origin",
        updates=(GitPushUpdate(source_ref="main", destination_ref="main"),),
    )
    with pytest.raises(UnsafeGitConfigurationError):
        connector.assess(request, ACTOR)


def test_local_remote_is_rejected_by_production_shaped_configuration(tmp_path: Path):
    work, _bare = make_repo(tmp_path)
    connector = make_connector(work, config=_network_config(work))
    request = GitPushRequest(
        remote="origin",
        updates=(GitPushUpdate(source_ref="main", destination_ref="main"),),
    )
    with pytest.raises(UnsafeRemoteError):
        connector.assess(request, ACTOR)


def test_transport_config_change_after_authorization_is_stale(tmp_path: Path):
    work, bare = make_repo(tmp_path)
    conn = new_conn()
    connector = make_connector(work)
    git(work, "branch", "feature")
    request = GitPushRequest(
        remote="origin",
        updates=(GitPushUpdate(source_ref="feature", destination_ref="feature"),),
    )
    assessment = connector.assess(request, ACTOR)
    action, evaluation = connector.build_and_evaluate(assessment)
    with conn:
        action_id = record_action(conn, action)
        decision_id = record_decision(conn, action_id, evaluation.decision_result)
    capability = connector.issue_engine_capability(
        assessment, evaluation, action_id=action_id, decision_id=decision_id
    )

    git(work, "config", "core.sshCommand", "evil-helper")
    with pytest.raises(PreflightStaleError):
        connector.execute(request, capability, ACTOR, conn)
    assert not git(work, "ls-remote", str(bare), "refs/heads/feature").strip()
