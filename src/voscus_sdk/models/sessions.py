"""LOCAL-ONLY Session correlation model.

A `Session` is **not** a server resource: there is no session HTTP route or
persistence. It is a lightweight, frozen, client-side correlation object whose id
is client-generated (`sess_<uuidv7>`) and whose timestamps are **SDK-local
convenience metadata only** — never authoritative server timestamps, and never to
be compared against server lifecycle timestamps (e.g. decision/execution
`created_at`). See the SDK README "Runtime dependency & packaging" / support matrix.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Mapping

__all__ = ["SessionStatus", "Session", "TERMINAL_SESSION_STATUSES"]


class SessionStatus(str, Enum):
    """Local session lifecycle status (mirrors the server vocabulary).

    Terminal = {ENDED, EXPIRED}. There is deliberately no ``COMPLETED`` — that
    value does not exist in the canonical vocabulary.
    """

    ACTIVE = "active"
    ENDED = "ended"
    EXPIRED = "expired"


TERMINAL_SESSION_STATUSES: frozenset[SessionStatus] = frozenset(
    {SessionStatus.ENDED, SessionStatus.EXPIRED}
)


@dataclass(frozen=True, slots=True)
class Session:
    """A local-only, non-persisted session correlation object."""

    session_id: str
    agent_name: str
    status: SessionStatus
    started_at: datetime
    completed_at: datetime | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    @property
    def is_terminal(self) -> bool:
        """True if the session is in a terminal status (ENDED/EXPIRED)."""
        return self.status in TERMINAL_SESSION_STATUSES
