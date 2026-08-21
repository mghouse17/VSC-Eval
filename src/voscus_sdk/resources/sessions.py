"""Live authenticated Sessions HTTP resource."""

from __future__ import annotations

from typing import Any, Mapping

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.identifiers import generate_idempotency_key
from voscus_sdk.models.sessions import TERMINAL_SESSION_STATUSES, Session, SessionStatus
from voscus_sdk.resources.base import Resource

__all__ = ["SessionsResource"]


class SessionsResource(Resource):
    """Create, fetch, and terminally complete persisted sessions."""

    def start(  # pylint: disable=too-many-arguments
        self, *, agent_name: str, metadata: Mapping[str, Any] | None = None,
        idempotency_key: str | None = None, project_key: str | None = None,
        project_id: str | None = None,
    ) -> Session:
        if not isinstance(agent_name, str) or not agent_name.strip():
            raise VoscusValidationError("agent_name must be a non-empty string")
        response = self._transport.request(
            "POST", "/sessions",
            json={"agent_name": agent_name, "metadata": dict(metadata or {})},
            idempotency_key=idempotency_key or generate_idempotency_key(),
            project_key=self._project_key(project_key, project_id),
        )
        return self._parse_model(Session, response)

    def get(self, session_id: str, *, project_key: str | None = None,
            project_id: str | None = None) -> Session:
        response = self._transport.request(
            "GET", f"/sessions/{session_id}",
            project_key=self._project_key(project_key, project_id),
        )
        return self._parse_model(Session, response)

    def complete(  # pylint: disable=too-many-arguments
        self, session: Session, *, status: SessionStatus = SessionStatus.COMPLETED,
        summary: str | None = None,
        idempotency_key: str | None = None, project_key: str | None = None,
        project_id: str | None = None,
    ) -> Session:
        if not isinstance(session, Session):
            raise VoscusValidationError("complete() requires a Session model, not a raw id")
        if status not in TERMINAL_SESSION_STATUSES:
            raise VoscusValidationError("session completion status must be terminal")
        body: dict[str, Any] = {"status": status.value}
        if summary is not None:
            body["summary"] = summary
        response = self._transport.request(
            "PATCH", f"/sessions/{session.session_id}", json=body,
            idempotency_key=idempotency_key or generate_idempotency_key(),
            project_key=self._project_key(project_key, project_id),
        )
        return self._parse_model(Session, response)
