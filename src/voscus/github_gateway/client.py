"""The GitHub API client (D1, D7): owns the credential + injected transport.

The **only** module that injects the bearer token and the fixed GitHub host/
headers. Every supported operation maps to exactly one method+path the client
constructs — the caller controls only validated typed fields, never a URL, method,
or header. Read-only observation GETs are authorized gateway inspection (they use
the token) and never raise on HTTP status; mutations return the raw response for the
executor to map/normalize. Only transport-level failures raise here.
"""

# pylint: disable=mixed-line-endings

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any, Mapping
from urllib.parse import urlencode

from voscus.github_gateway.auth import GitHubCredential
from voscus.github_gateway.config import GitHubGatewayConfig
from voscus.github_gateway.errors import GitHubTimeoutError, GitHubUpstreamError
from voscus.transport import (
    HttpRequest,
    HttpTransport,
    TransportError,
    TransportTimeoutError,
    header_value,
)

__all__ = ["GitHubClient", "GitHubApiResponse"]

# Owned in ONE place so an API-version bump is a single-line change (D7).
_API_VERSION = "2026-03-10"
_ACCEPT = "application/vnd.github+json"
_USER_AGENT = "voscus-github-gateway"


@dataclass(frozen=True, kw_only=True)
class GitHubApiResponse:
    """A parsed GitHub API response (safe metadata only)."""

    status_code: int
    json: Any
    request_id: str | None
    retry_after_seconds: float | None

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 300


class GitHubClient:
    """Constructs + sends the fixed GitHub API calls for each supported operation."""

    def __init__(
        self,
        credential: GitHubCredential,
        transport: HttpTransport,
        config: GitHubGatewayConfig,
    ) -> None:
        self._credential = credential
        self._transport = transport
        self._config = config

    # --- core -----------------------------------------------------------------
    def _headers(self, *, has_body: bool) -> dict[str, str]:
        headers = {
            "Authorization": self._credential.authorization_header(),
            "Accept": _ACCEPT,
            "X-GitHub-Api-Version": _API_VERSION,
            "User-Agent": _USER_AGENT,
        }
        if has_body:
            headers["Content-Type"] = "application/json"
        return headers

    def _send(
        self, method: str, path: str, *, body: Mapping[str, Any] | None = None
    ) -> GitHubApiResponse:
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        request = HttpRequest(
            method=method, url=f"{self._config.api_base}{path}",
            headers=self._headers(has_body=payload is not None), body=payload,
        )
        try:
            response = self._transport.send(request)
        except TransportTimeoutError as exc:
            raise GitHubTimeoutError(detail=exc.code) from exc
        except TransportError as exc:
            raise GitHubUpstreamError(detail=exc.code) from exc
        return _parse(response.status_code, response.body, response.headers)

    # --- read-only observations (authorized inspection) -----------------------
    def get_pull_request(self, owner: str, repo: str, number: int) -> GitHubApiResponse:
        return self._send("GET", f"/repos/{owner}/{repo}/pulls/{number}")

    def list_pull_request_files(  # pylint: disable=too-many-arguments
        self, owner: str, repo: str, number: int, *, page: int, per_page: int = 100,
    ) -> GitHubApiResponse:
        """Return one bounded page from the fixed pull-request files endpoint."""
        query = urlencode({"page": str(page), "per_page": str(per_page)})
        return self._send(
            "GET", f"/repos/{owner}/{repo}/pulls/{number}/files?{query}"
        )

    def list_pull_requests(
        self, owner: str, repo: str, *, head: str, base: str,
    ) -> GitHubApiResponse:
        query = urlencode({"state": "open", "head": head, "base": base})
        return self._send("GET", f"/repos/{owner}/{repo}/pulls?{query}")

    def get_branch(self, owner: str, repo: str, branch: str) -> GitHubApiResponse:
        return self._send("GET", f"/repos/{owner}/{repo}/branches/{branch}")

    def get_repository(self, owner: str, repo: str) -> GitHubApiResponse:
        return self._send("GET", f"/repos/{owner}/{repo}")

    def get_content(
        self, owner: str, repo: str, path: str, ref: str
    ) -> GitHubApiResponse:
        return self._send("GET", f"/repos/{owner}/{repo}/contents/{path}?ref={ref}")

    def get_workflow(self, owner: str, repo: str, workflow_id: str) -> GitHubApiResponse:
        return self._send("GET", f"/repos/{owner}/{repo}/actions/workflows/{workflow_id}")

    def get_workflow_run(self, owner: str, repo: str, run_id: int) -> GitHubApiResponse:
        return self._send("GET", f"/repos/{owner}/{repo}/actions/runs/{run_id}")

    def list_workflow_runs(
        self, owner: str, repo: str, workflow_id: str, *, branch: str,
    ) -> GitHubApiResponse:
        query = urlencode({
            "event": "workflow_dispatch", "branch": branch,
            "per_page": "100",
        })
        return self._send(
            "GET",
            f"/repos/{owner}/{repo}/actions/workflows/{workflow_id}/runs?{query}",
        )

    def get_commit(self, owner: str, repo: str, sha: str) -> GitHubApiResponse:
        return self._send("GET", f"/repos/{owner}/{repo}/commits/{sha}")

    def list_commits(  # pylint: disable=too-many-arguments
        self, owner: str, repo: str, *, sha: str, path: str, per_page: int,
    ) -> GitHubApiResponse:
        """First-parent history for one path, bounded by ``per_page``.

        The path filter is the provider's, not ours: recovery needs the commits
        that touched exactly this file, and a caller-side filter over an
        unfiltered page could silently miss the one it wanted.
        """
        query = urlencode({"sha": sha, "path": path, "per_page": str(per_page)})
        return self._send("GET", f"/repos/{owner}/{repo}/commits?{query}")

    def get_release_by_tag(self, owner: str, repo: str, tag: str) -> GitHubApiResponse:
        return self._send("GET", f"/repos/{owner}/{repo}/releases/tags/{tag}")

    # --- mutations (one fixed endpoint each) ----------------------------------
    def create_pull_request(
        self, owner: str, repo: str, body: Mapping[str, Any]
    ) -> GitHubApiResponse:
        return self._send("POST", f"/repos/{owner}/{repo}/pulls", body=body)

    def update_pull_request(
        self, owner: str, repo: str, number: int, body: Mapping[str, Any]
    ) -> GitHubApiResponse:
        return self._send("PATCH", f"/repos/{owner}/{repo}/pulls/{number}", body=body)

    def merge_pull_request(
        self, owner: str, repo: str, number: int, body: Mapping[str, Any]
    ) -> GitHubApiResponse:
        return self._send("PUT", f"/repos/{owner}/{repo}/pulls/{number}/merge", body=body)

    def delete_ref(self, owner: str, repo: str, ref: str) -> GitHubApiResponse:
        return self._send("DELETE", f"/repos/{owner}/{repo}/git/refs/{ref}")

    def put_content(
        self, owner: str, repo: str, path: str, body: Mapping[str, Any]
    ) -> GitHubApiResponse:
        return self._send("PUT", f"/repos/{owner}/{repo}/contents/{path}", body=body)

    def dispatch_workflow(
        self, owner: str, repo: str, workflow_id: str, body: Mapping[str, Any]
    ) -> GitHubApiResponse:
        return self._send(
            "POST", f"/repos/{owner}/{repo}/actions/workflows/{workflow_id}/dispatches",
            body=body,
        )

    def create_release(
        self, owner: str, repo: str, body: Mapping[str, Any]
    ) -> GitHubApiResponse:
        return self._send("POST", f"/repos/{owner}/{repo}/releases", body=body)

    @staticmethod
    def encode_content(content: bytes) -> str:
        """Base64-encode content for the contents API (never persisted)."""
        return base64.b64encode(content).decode("ascii")


def _parse(status_code: int, body: bytes, headers: Mapping[str, str]) -> GitHubApiResponse:
    try:
        parsed = json.loads(body) if body else None
    except (json.JSONDecodeError, UnicodeDecodeError):
        parsed = None
    return GitHubApiResponse(
        status_code=status_code, json=parsed,
        request_id=header_value(headers, "X-GitHub-Request-Id"),
        retry_after_seconds=_retry_after(headers),
    )


def _retry_after(headers: Mapping[str, str]) -> float | None:
    raw = header_value(headers, "Retry-After")
    if raw is not None:
        try:
            return float(raw)
        except ValueError:
            return None
    reset = header_value(headers, "X-RateLimit-Reset")
    if reset is not None:
        try:
            return float(reset)  # epoch seconds; caller derives the delta if needed
        except ValueError:
            return None
    return None
