"""Security hardening of `voscus approvals` request construction.

Guarantees under test (documented in docs/cli.md, "approvals" → Request safety):
- an approval ID is always ONE percent-encoded path segment: it can never add
  segments, a query, or a fragment, so it cannot retarget the operator-
  authenticated request to another endpoint;
- IDs that can never be valid (empty, whitespace, ".", "..", non-printable)
  are refused locally with exit 2 and no network call;
- redirects are never followed, so the operator key is never re-sent to a
  redirect target (another host or otherwise);
- a malformed operator key fails as a clean configuration error, not a traceback.
"""

from __future__ import annotations

import http.server
import json
import threading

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


@pytest.fixture(autouse=True)
def _operator_environment(monkeypatch):
    monkeypatch.setenv("VOSCUS_API_URL", "https://voscus.test")
    monkeypatch.setenv("VOSCUS_OPERATOR_KEY", "operator-secret")


def _run(capsys, argv):
    code = cli.main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _record_urlopen(monkeypatch):
    calls = []

    def fake_urlopen(request, timeout):  # pylint: disable=unused-argument
        calls.append(request.full_url)
        return _Response({"approval_id": "x", "status": "approved", "reviewer": "op"})

    monkeypatch.setattr(cli, "urlopen", fake_urlopen)
    return calls


@pytest.mark.parametrize("verb", ["approve", "reject"])
@pytest.mark.parametrize("approval_id", [
    "../admin/reload-policy#",
    "x/../../admin/reload-policy?",
    "a/b",
    "id?status=approved",
    "id#frag",
])
def test_reserved_characters_stay_inside_one_path_segment(
    monkeypatch, capsys, verb, approval_id,
):
    calls = _record_urlopen(monkeypatch)
    code, _, err = _run(capsys, ["approvals", verb, approval_id, "--reason", "r"])
    assert (code, err) == (0, "")
    assert len(calls) == 1
    url = calls[0]
    prefix = "https://voscus.test/approvals/"
    assert url.startswith(prefix)
    segment, suffix = url[len(prefix):].rsplit("/", 1)
    assert suffix == verb
    assert "/" not in segment and "?" not in segment and "#" not in segment


@pytest.mark.parametrize("approval_id", ["", "   ", ".", "..", "a\nb", "a\x1b[31m"])
def test_impossible_ids_are_refused_locally(monkeypatch, capsys, approval_id):
    calls = _record_urlopen(monkeypatch)
    code, _, err = _run(capsys, ["approvals", "approve", approval_id, "--reason", "r"])
    assert code == cli.EXIT_USAGE_ERROR
    assert err.strip() == "error: invalid approval id"
    assert not calls


def test_ordinary_ids_are_sent_unchanged(monkeypatch, capsys):
    calls = _record_urlopen(monkeypatch)
    approval_id = "7e4ae2e8-6aeb-445f-9164-3b713630ab5a"
    code, _, _ = _run(capsys, ["approvals", "approve", approval_id, "--reason", "r"])
    assert code == cli.EXIT_OK
    assert calls == [f"https://voscus.test/approvals/{approval_id}/approve"]


def test_operator_key_with_control_characters_is_a_clean_config_error(
    monkeypatch, capsys,
):
    calls = _record_urlopen(monkeypatch)
    monkeypatch.setenv("VOSCUS_OPERATOR_KEY", "key\nInjected: header")
    code, out, err = _run(capsys, ["approvals", "list"])
    assert code == cli.EXIT_ENGINE_ERROR
    assert out == ""
    assert err.strip() == "error: VOSCUS_OPERATOR_KEY must be printable ASCII"
    assert not calls


def test_redirect_is_not_followed_and_key_never_reaches_target(monkeypatch, capsys):
    received = []

    class Target(http.server.BaseHTTPRequestHandler):
        """Stands in for a different host the redirect points at."""

        def do_GET(self):  # noqa: N802  # pylint: disable=invalid-name
            received.append(self.headers.get("X-Voscus-Admin-Key"))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"approvals": []}')

        def log_message(self, *_args):
            pass

    target = http.server.HTTPServer(("127.0.0.1", 0), Target)

    class Redirector(http.server.BaseHTTPRequestHandler):
        """The configured API URL, answering every request with a 302."""

        def do_GET(self):  # noqa: N802  # pylint: disable=invalid-name
            self.send_response(302)
            # A different origin (host name and port) than the configured API.
            self.send_header("Location", f"http://localhost:{target.server_port}/stolen")
            self.end_headers()

        def log_message(self, *_args):
            pass

    redirector = http.server.HTTPServer(("127.0.0.1", 0), Redirector)
    servers = (target, redirector)
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("VOSCUS_API_URL", f"http://127.0.0.1:{redirector.server_port}")
        code, out, err = _run(capsys, ["approvals", "list"])
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()

    assert not received
    assert code == cli.EXIT_ENGINE_ERROR
    assert out == ""
    assert "redirected (302)" in err and "not followed" in err
    assert err.isascii()  # Windows consoles mangle non-ASCII on stderr
