"""Live authenticated Sessions HTTP resource."""

from __future__ import annotations

from typing import Any, Mapping
from urllib.parse import urlencode

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.identifiers import generate_idempotency_key, path_segment
from voscus_sdk.models.common import Page
from voscus_sdk.models.sessions import (
    TERMINAL_SESSION_STATUSES,
    Session,
    SessionListItem,
    SessionStatus,
)
from voscus_sdk.resources.base import Resource

__all__ = ["SessionsResource"]

_MAX_SUMMARY = 4096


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
            "GET", f"/sessions/{path_segment(session_id, field='session_id')}",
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
            "PATCH", f"/sessions/{path_segment(session.session_id, field='session_id')}", json=body,
            idempotency_key=idempotency_key or generate_idempotency_key(),
            project_key=self._project_key(project_key, project_id),
        )
        return self._parse_model(Session, response)

    def cancel(  # pylint: disable=too-many-arguments
        self, session: Session, *, summary: str,
        idempotency_key: str | None = None, project_key: str | None = None,
        project_id: str | None = None,
    ) -> Session:
        """Cancel a Session — ``POST /sessions/{id}/cancel``.

        ``summary`` is the reason and is required: a cancellation whose reason
        is unrecorded is history nobody can read later. It is validated here as
        well as server-side so an obviously empty value costs no round trip;
        the server remains the enforcement point.

        :meth:`complete` still reaches every terminal status, cancellation
        included, through ``PATCH``. It is deliberately NOT rerouted here:
        the two paths share one completion fingerprint, so this method buys
        clarity at the call site rather than different semantics, and leaving
        ``complete`` alone keeps it working against a server that predates this
        route. **This method requires a server that serves it** — an older
        deployment answers 404, which is indistinguishable from the
        non-disclosing 404 the lifecycle surface uses, so there is no safe
        client-side fallback and none is attempted.
        """
        if not isinstance(session, Session):
            raise VoscusValidationError("cancel() requires a Session model, not a raw id")
        if not isinstance(summary, str) or not summary.strip():
            raise VoscusValidationError("summary must be a non-empty string")
        if len(summary) > _MAX_SUMMARY:
            raise VoscusValidationError(
                f"summary must not exceed {_MAX_SUMMARY} characters"
            )
        response = self._transport.request(
            "POST", f"/sessions/{path_segment(session.session_id, field='session_id')}/cancel",
            # The caller's exact bytes: the server fingerprints what it stores,
            # so stripping here would make an idempotent retry a conflict.
            json={"summary": summary},
            idempotency_key=idempotency_key or generate_idempotency_key(),
            project_key=self._project_key(project_key, project_id),
        )
        return self._parse_model(Session, response)

    def list(  # pylint: disable=too-many-arguments,too-many-locals
        self, *, status: str | None = None,
        started_from: str | None = None, started_to: str | None = None,
        ended_from: str | None = None, ended_to: str | None = None,
        limit: int | None = None, cursor: str | None = None,
        project_key: str | None = None, project_id: str | None = None,
    ) -> Page:
        """The caller's own Sessions in one Project — ``GET /sessions``.

        Returns a :class:`~voscus_sdk.models.common.Page` of
        :class:`~voscus_sdk.models.sessions.SessionListItem`. ``Page`` is not
        generic, so the item type is documented rather than parameterized.

        Pass ``page.next_cursor`` back as ``cursor`` until it is ``None``. Do not
        change the filters mid-traversal: the server binds each token to its
        normalized filter set and refuses a mismatch. Changing ``limit`` IS
        allowed -- page size is not part of that binding.

        There is deliberately **no ``agent_id`` parameter.** The listing is
        already scoped to the authenticated agent, so naming that agent changes
        nothing and naming another is refused with a 400. A parameter whose only
        two outcomes are "no effect" and "error" is not worth offering.
        """
        params: dict[str, str] = {}
        for key, value in (
            ("status", status), ("started_from", started_from),
            ("started_to", started_to), ("ended_from", ended_from),
            ("ended_to", ended_to), ("cursor", cursor),
        ):
            if value is not None:
                params[key] = value
        if limit is not None:
            params["limit"] = str(limit)
        # The server needs an explicit opt-in only where an offset contract also
        # exists; this surface is cursor-only, so the filters alone are enough.
        query = ("?" + urlencode(params)) if params else ""
        response = self._transport.request(
            "GET", "/sessions" + query,
            project_key=self._project_key(project_key, project_id),
        )
        return self._parse_page(SessionListItem, response, envelope="sessions")
