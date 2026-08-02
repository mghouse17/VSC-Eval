"""Automatic execution and gateway-ledger renewal during provider I/O."""

from __future__ import annotations

import time

import pytest

from tests.github_gateway_support import (
    ACTOR,
    FakeTransport,
    make_gateway,
    new_conn,
    pr_json,
)
from voscus.github_gateway import CreatePullRequest
from voscus.github_gateway.errors import GitHubGatewayError


class _SlowTransport(FakeTransport):
    def __init__(self, conn, *, fence: bool = False) -> None:
        super().__init__()
        self._conn = conn
        self._fence = fence
        self.before = None
        self.after = None

    def send(self, request):
        if request.method == "POST":
            self.before = _heartbeat_state(self._conn)
            if self._fence:
                with self._conn:
                    self._conn.execute(
                        "UPDATE executions SET fencing_token = fencing_token + 1 "
                        "WHERE status = 'executing'"
                    )
            time.sleep(1.2)
            self.after = _heartbeat_state(self._conn)
        return super().send(request)


def _heartbeat_state(conn):
    execution = conn.execute(
        "SELECT heartbeat_at FROM executions ORDER BY created_at DESC LIMIT 1"
    ).fetchone()
    gateway = conn.execute(
        "SELECT heartbeat_at FROM github_gateway_requests "
        "ORDER BY created_at DESC LIMIT 1"
    ).fetchone()
    return (execution[0] if execution else None, gateway[0] if gateway else None)


def _request():
    return CreatePullRequest(
        owner="octocat", repository="hello-world", title="heartbeat",
        head="feature", base="dev",
    )


def test_gateway_renews_execution_and_gateway_ledger_during_provider_call(tmp_path):
    conn = new_conn(str(tmp_path / "github-heartbeat.db"))
    transport = _SlowTransport(conn).route(
        "POST", "/pulls", 201, pr_json(number=9, base="dev"),
    )
    gateway = make_gateway(
        conn, transport, heartbeat_interval_seconds=0.15,
        heartbeat_lease_seconds=1,
    )

    result = gateway.execute(_request(), actor=ACTOR, idempotency_key="github-heartbeat")

    assert result.execution_status.value == "succeeded"
    assert transport.before is not None and transport.after is not None
    assert transport.after[0] != transport.before[0]
    assert transport.after[1] != transport.before[1]
    conn.close()


def test_gateway_heartbeat_fencing_quarantines_provider_outcome(tmp_path):
    conn = new_conn(str(tmp_path / "github-heartbeat-fenced.db"))
    transport = _SlowTransport(conn, fence=True).route(
        "POST", "/pulls", 201, pr_json(number=9, base="dev"),
    )
    gateway = make_gateway(
        conn, transport, heartbeat_interval_seconds=0.15,
        heartbeat_lease_seconds=1,
    )

    with pytest.raises(GitHubGatewayError):
        gateway.execute(
            _request(), actor=ACTOR, idempotency_key="github-heartbeat-fenced",
        )

    execution = conn.execute("SELECT status FROM executions").fetchone()[0]
    ledger = conn.execute("SELECT status FROM github_gateway_requests").fetchone()[0]
    assert execution == "unknown" and ledger == "unknown"
    conn.close()
