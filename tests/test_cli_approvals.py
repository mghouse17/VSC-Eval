"""The approvals CLI is an authenticated HTTP client, never a DB writer."""

from __future__ import annotations

import json
from urllib.error import URLError

import pytest

from voscus import cli


class _Response:
    def __init__(self, body):
        self._body = json.dumps(body).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return self._body


def _run(capsys, argv):
    code = cli.main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


@pytest.fixture(autouse=True)
def _operator_environment(monkeypatch):
    monkeypatch.setenv("VOSCUS_API_URL", "https://voscus.test")
    monkeypatch.setenv("VOSCUS_OPERATOR_KEY", "operator-secret")


def test_list_calls_authenticated_api_and_never_opens_database(monkeypatch, capsys):
    captured = {}

    def fake_urlopen(request, timeout):
        captured.update(url=request.full_url, headers=dict(request.headers), timeout=timeout)
        return _Response({
            "approvals": [{"approval_id": "approval-1", "status": "pending",
                           "requested_at": "2026-08-01", "action_type": "file"}],
            "next_cursor": None,
        })

    monkeypatch.setattr(cli, "urlopen", fake_urlopen)
    monkeypatch.setattr(cli, "connect_db", lambda *_a, **_k: pytest.fail("DB opened"))
    code, out, err = _run(capsys, ["approvals", "list"])
    assert (code, err) == (0, "")
    assert "approval-1" in out
    assert captured["url"].endswith("/approvals?status=pending&limit=100")
    assert captured["headers"]["X-voscus-admin-key"] == "operator-secret"


def test_approve_posts_reason_without_self_asserted_reviewer(monkeypatch, capsys):
    captured = {}

    def fake_urlopen(request, timeout):
        captured.update(
            method=request.method, url=request.full_url,
            body=json.loads(request.data.decode("utf-8")), timeout=timeout,
        )
        return _Response({"approval_id": "approval-1", "status": "approved",
                          "reviewer": "operator-alice"})

    monkeypatch.setattr(cli, "urlopen", fake_urlopen)
    monkeypatch.setattr(cli, "connect_db", lambda *_a, **_k: pytest.fail("DB opened"))
    code, out, err = _run(
        capsys, ["approvals", "approve", "approval-1", "--reason", "reviewed"]
    )
    assert (code, err) == (0, "")
    assert "approved by operator-alice" in out
    assert captured["method"] == "POST"
    assert captured["url"].endswith("/approvals/approval-1/approve")
    assert captured["body"] == {"reason": "reviewed"}


def test_reject_json_returns_server_record(monkeypatch, capsys):
    monkeypatch.setattr(
        cli, "urlopen",
        lambda *_a, **_k: _Response(
            {"approval_id": "approval-1", "status": "rejected",
             "reviewer": "operator-alice", "reason": "unsafe"}
        ),
    )
    code, out, _err = _run(
        capsys,
        ["approvals", "reject", "approval-1", "--reason", "unsafe", "--json"],
    )
    assert code == 0
    assert json.loads(out)["status"] == "rejected"


def test_reviewed_by_option_no_longer_exists():
    with pytest.raises(SystemExit) as exc:
        cli.main([
            "approvals", "approve", "approval-1", "--reason", "ok",
            "--reviewed-by", "self-asserted",
        ])
    assert exc.value.code == 2


def test_missing_operator_key_fails_closed(monkeypatch, capsys):
    monkeypatch.delenv("VOSCUS_OPERATOR_KEY")
    code, _out, err = _run(capsys, ["approvals", "list"])
    assert code == 1
    assert "VOSCUS_OPERATOR_KEY is required" in err


def test_invalid_or_credential_bearing_url_is_rejected(monkeypatch, capsys):
    monkeypatch.setenv("VOSCUS_API_URL", "https://user:password@voscus.test")
    code, out, err = _run(capsys, ["approvals", "list"])
    assert code == 1
    assert "password" not in out + err


def test_network_failure_does_not_leak_exception_detail(monkeypatch, capsys):
    marker = "internal-network-secret"
    monkeypatch.setattr(cli, "urlopen", lambda *_a, **_k: (_ for _ in ()).throw(
        URLError(marker)
    ))
    code, out, err = _run(capsys, ["approvals", "list"])
    assert code == 1
    assert marker not in out + err
    assert "approval API is unavailable" in err


def test_list_json_is_valid_server_projection(monkeypatch, capsys):
    approvals = [{"approval_id": "approval-1", "status": "pending"}]
    monkeypatch.setattr(
        cli, "urlopen", lambda *_a, **_k: _Response({"approvals": approvals})
    )
    code, out, _err = _run(capsys, ["approvals", "list", "--json"])
    assert code == 0
    assert json.loads(out) == approvals


def test_approval_cli_has_no_database_option():
    with pytest.raises(SystemExit) as exc:
        cli.main(["approvals", "list", "--db", "data/voscus.db"])
    assert exc.value.code == 2
