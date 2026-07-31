"""Unit tests for the in-process ApprovalWaiter (Option-B bounded contract)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from voscus.agent_runtime import (
    ApprovalWaiter,
    ExecutionCancelledError,
    ExecutionExpiredError,
    ExecutionRejectedError,
    ExecutionTimedOutError,
)
from voscus.agent_runtime import approval_waiter as waiter_mod
from voscus.db.service import DatabaseService
from voscus.domain_model.enums import ApprovalStatus
from voscus.guarded_files.models import FilesystemActionRequest, FilesystemOperation
from tests.agent_runtime_support import ACTOR, fs_connector, new_conn
from tests.guarded_files_support import ScriptedGitRunner

_SENTINEL_CONN = object()


def _NOOP_SWEEP(*_args):  # pylint: disable=invalid-name
    """No-op expiry sweep for unit tests that use a sentinel (non-DB) connection."""
    return None


def _stub_status(monkeypatch, *statuses):
    """Make load_approval yield the given statuses (last one repeats)."""
    seq = list(statuses)

    def fake_load(_conn, _approval_id):
        status = seq.pop(0) if len(seq) > 1 else seq[0]
        return None if status is None else SimpleNamespace(status=status, reviewer="r")

    monkeypatch.setattr(waiter_mod, "load_approval", fake_load)


def test_approved_returns_the_approval(monkeypatch):
    _stub_status(monkeypatch, ApprovalStatus.APPROVED)
    waiter = ApprovalWaiter(_SENTINEL_CONN, expiry_sweep=_NOOP_SWEEP)
    approval = waiter.wait("appr-1", timeout=5, poll_interval=1)
    assert approval.status is ApprovalStatus.APPROVED


@pytest.mark.parametrize(
    ("status", "error"),
    [
        (ApprovalStatus.REJECTED, ExecutionRejectedError),
        (ApprovalStatus.EXPIRED, ExecutionExpiredError),
        (ApprovalStatus.CANCELLED, ExecutionCancelledError),
    ],
)
def test_terminal_non_approval_raises(monkeypatch, status, error):
    _stub_status(monkeypatch, status)
    waiter = ApprovalWaiter(_SENTINEL_CONN, expiry_sweep=_NOOP_SWEEP)
    with pytest.raises(error) as excinfo:
        waiter.wait("appr-1", timeout=5, poll_interval=1)
    assert excinfo.value.approval_id == "appr-1"


def test_pending_then_deadline_times_out(monkeypatch):
    _stub_status(monkeypatch, ApprovalStatus.PENDING)
    ticks = iter([0.0, 100.0])
    waiter = ApprovalWaiter(
        _SENTINEL_CONN, expiry_sweep=_NOOP_SWEEP, clock=lambda: next(ticks, 100.0), sleep=lambda _s: None
    )
    with pytest.raises(ExecutionTimedOutError):
        waiter.wait("appr-1", timeout=10, poll_interval=1)


def test_missing_row_keeps_waiting_until_deadline(monkeypatch):
    _stub_status(monkeypatch, None)
    ticks = iter([0.0, 100.0])
    waiter = ApprovalWaiter(
        _SENTINEL_CONN, expiry_sweep=_NOOP_SWEEP, clock=lambda: next(ticks, 100.0), sleep=lambda _s: None
    )
    with pytest.raises(ExecutionTimedOutError):
        waiter.wait("appr-1", timeout=10, poll_interval=1)


def test_first_read_before_any_sleep(monkeypatch):
    """An already-APPROVED approval returns without ever sleeping."""
    _stub_status(monkeypatch, ApprovalStatus.APPROVED)
    slept: list[float] = []
    waiter = ApprovalWaiter(_SENTINEL_CONN, expiry_sweep=_NOOP_SWEEP, sleep=slept.append)
    waiter.wait("appr-1", timeout=5, poll_interval=1)
    assert slept == []


def test_sleep_capped_to_remaining_deadline(monkeypatch):
    """poll_interval is clamped so the waiter never sleeps past the deadline."""
    _stub_status(monkeypatch, ApprovalStatus.PENDING, ApprovalStatus.APPROVED)
    slept: list[float] = []
    ticks = iter([0.0, 9.5])  # start, then 0.5s remaining of a 10s budget
    waiter = ApprovalWaiter(
        _SENTINEL_CONN, expiry_sweep=_NOOP_SWEEP, clock=lambda: next(ticks, 9.5), sleep=slept.append
    )
    waiter.wait("appr-1", timeout=10, poll_interval=5)
    assert slept == [0.5]  # min(poll_interval=5, remaining=0.5)


@pytest.mark.parametrize("bad", [0, -1, float("inf"), float("nan"), True, "5"])
def test_invalid_timeout_rejected(bad):
    waiter = ApprovalWaiter(_SENTINEL_CONN, expiry_sweep=_NOOP_SWEEP)
    with pytest.raises(ValueError):
        waiter.wait("appr-1", timeout=bad)


@pytest.mark.parametrize("bad", [0, -1, float("inf")])
def test_invalid_poll_interval_rejected(bad):
    waiter = ApprovalWaiter(_SENTINEL_CONN, expiry_sweep=_NOOP_SWEEP)
    with pytest.raises(ValueError):
        waiter.wait("appr-1", timeout=5, poll_interval=bad)


# --- integration against the real store (load_approval + resolve_approval) ---

def _pending_escalation(conn, tmp_path: Path) -> tuple[DatabaseService, str]:
    (tmp_path / "a.txt").write_text("v1")
    runner = ScriptedGitRunner(toplevel=str(tmp_path), tracked=True)
    connector = fs_connector(tmp_path, runner=runner)
    req = FilesystemActionRequest(
        operation=FilesystemOperation.WRITE, path="a.txt", content="v2", overwrite=True
    )
    assessment = connector.assess(req, ACTOR)
    action, evaluation = connector.build_and_evaluate(assessment)
    assert evaluation.decision_result.decision.value == "ESCALATE"
    db = DatabaseService(conn)
    _action_id, _decision_id, escalation_id = db.persist_evaluation(action, evaluation, "req_x")
    assert escalation_id is not None
    return db, escalation_id


def test_real_store_approved(tmp_path: Path):
    conn = new_conn()
    db, escalation_id = _pending_escalation(conn, tmp_path)
    db.resolve_approval(approval_id=escalation_id, outcome="approved", reason="ok")
    approval = ApprovalWaiter(conn).wait(escalation_id, timeout=5, poll_interval=1)
    assert approval.status is ApprovalStatus.APPROVED
    assert approval.approval_id == escalation_id


def test_real_store_rejected(tmp_path: Path):
    conn = new_conn()
    db, escalation_id = _pending_escalation(conn, tmp_path)
    db.resolve_approval(approval_id=escalation_id, outcome="rejected", reason="no")
    with pytest.raises(ExecutionRejectedError):
        ApprovalWaiter(conn).wait(escalation_id, timeout=5, poll_interval=1)
