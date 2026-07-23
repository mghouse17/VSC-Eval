"""LOCAL-ONLY Runs resource.

Performs **no HTTP** — runs are client-side correlation objects nested under a
local `Session` (there is no server run route). `start` accepts the frozen
`Session` model (not a raw id) and stores `session.session_id`. Completion is a
pure, history-preserving transition (see `complete`). Clock injectable for tests.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from typing import Any, Callable, Mapping

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.identifiers import generate_run_id
from voscus_sdk.logging import logger
from voscus_sdk.models.runs import TERMINAL_RUN_STATUSES, Run, RunStatus
from voscus_sdk.models.sessions import Session

__all__ = ["RunsResource"]


def _utc_now() -> datetime:
    return datetime.now(UTC)


class RunsResource:
    """Create and complete local-only `Run` correlation objects."""

    __slots__ = ("_clock",)

    def __init__(self, *, clock: Callable[[], datetime] = _utc_now) -> None:
        self._clock = clock

    def start(
        self,
        *,
        session: Session,
        objective: str,
        metadata: Mapping[str, Any] | None = None,
    ) -> Run:
        """Create a new local `Run` (RUNNING) under ``session``. No HTTP performed.

        Accepts the frozen `Session` model (not a raw id) and stores
        ``session.session_id`` — the SDK cannot validate a raw session identifier
        it has no registry for.
        """
        if not isinstance(session, Session):
            raise VoscusValidationError("start() requires a Session model, not a raw id")
        if not isinstance(objective, str) or not objective.strip():
            raise VoscusValidationError("objective must be a non-empty string")
        run = Run(
            run_id=generate_run_id(),
            session_id=session.session_id,
            objective=objective,
            status=RunStatus.RUNNING,
            started_at=self._clock(),
            completed_at=None,
            summary=None,
            metadata=dict(metadata or {}),  # copy — never alias the caller's dict
        )
        logger.info(
            "voscus_sdk.run_started",
            extra={"run_id": run.run_id, "session_id": run.session_id},
        )
        return run

    def complete(
        self, run: Run, *, status: RunStatus, summary: str | None = None
    ) -> Run:
        """Complete a local `Run` with a terminal status.

        Model-only (never a raw id). History-preserving:
        - non-terminal → a new frozen terminal model (identifier, start timestamp,
          objective, copied metadata, and parent ``session_id`` preserved; only
          status/completed_at/summary set);
        - already-terminal with the **same** status → the **same** model unchanged
          (original ``completed_at`` and ``summary`` preserved);
        - already-terminal with a **different** status → ``VoscusValidationError``.
        """
        if not isinstance(run, Run):
            raise VoscusValidationError("complete() requires a Run model, not a raw id")
        if status not in TERMINAL_RUN_STATUSES:
            raise VoscusValidationError(
                f"run completion status must be terminal "
                f"({', '.join(sorted(s.value for s in TERMINAL_RUN_STATUSES))})"
            )
        if run.is_terminal:
            if run.status is status:
                return run  # idempotent: same terminal status returns the same model
            raise VoscusValidationError(
                "run is already terminal in a different status; cannot re-complete"
            )
        completed = replace(
            run, status=status, completed_at=self._clock(), summary=summary
        )
        logger.info(
            "voscus_sdk.run_completed",
            extra={"run_id": completed.run_id, "status": status.value},
        )
        return completed
