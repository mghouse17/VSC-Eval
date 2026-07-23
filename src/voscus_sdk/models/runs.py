"""LOCAL-ONLY Run correlation model.

A `Run` is **not** a server resource: there is no run HTTP route or persistence.
It is a frozen, client-side correlation object nested under a local `Session`; its
id is client-generated (`run_<uuidv7>`) and its timestamps are **SDK-local
convenience metadata only** — never authoritative server timestamps. The parent
link is captured as `session_id` (copied from the `Session` model at construction).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Mapping

__all__ = ["RunStatus", "Run", "TERMINAL_RUN_STATUSES"]


class RunStatus(str, Enum):
    """Local run lifecycle status (mirrors the server vocabulary).

    Terminal = {SUCCEEDED, FAILED, CANCELLED, TIMED_OUT}. There is deliberately no
    ``COMPLETED`` — that value does not exist in the canonical vocabulary.
    """

    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"


TERMINAL_RUN_STATUSES: frozenset[RunStatus] = frozenset(
    {RunStatus.SUCCEEDED, RunStatus.FAILED, RunStatus.CANCELLED, RunStatus.TIMED_OUT}
)


@dataclass(frozen=True, slots=True)
class Run:  # pylint: disable=too-many-instance-attributes
    """A local-only, non-persisted run correlation object."""

    run_id: str
    session_id: str
    objective: str
    status: RunStatus
    started_at: datetime
    completed_at: datetime | None = None
    summary: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    @property
    def is_terminal(self) -> bool:
        """True if the run is in a terminal status."""
        return self.status in TERMINAL_RUN_STATUSES
