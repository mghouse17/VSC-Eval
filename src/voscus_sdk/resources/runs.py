"""Live authenticated Runs HTTP resource."""

from __future__ import annotations

from typing import Any, Mapping

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.identifiers import generate_idempotency_key
from voscus_sdk.models.runs import TERMINAL_RUN_STATUSES, Run, RunStatus
from voscus_sdk.models.sessions import Session
from voscus_sdk.resources.base import Resource

__all__ = ["RunsResource"]


class RunsResource(Resource):
    """Create, fetch, and terminally complete persisted runs."""

    def start(  # pylint: disable=too-many-arguments
        self, *, session: Session, objective: str,
        metadata: Mapping[str, Any] | None = None,
        idempotency_key: str | None = None, project_id: str | None = None,
    ) -> Run:
        if not isinstance(session, Session):
            raise VoscusValidationError("start() requires a Session model, not a raw id")
        if not isinstance(objective, str) or not objective.strip():
            raise VoscusValidationError("objective must be a non-empty string")
        response = self._transport.request(
            "POST", f"/sessions/{session.session_id}/runs",
            json={"objective": objective, "metadata": dict(metadata or {})},
            idempotency_key=idempotency_key or generate_idempotency_key(),
            project_id=self._scope(project_id),
        )
        return Run.from_response(response.body, meta=self._meta(response))

    def get(self, run_id: str, *, project_id: str | None = None) -> Run:
        response = self._transport.request(
            "GET", f"/runs/{run_id}", project_id=self._scope(project_id),
        )
        return Run.from_response(response.body, meta=self._meta(response))

    def complete(  # pylint: disable=too-many-arguments
        self, run: Run, *, status: RunStatus, summary: str | None = None,
        idempotency_key: str | None = None, project_id: str | None = None,
    ) -> Run:
        if not isinstance(run, Run):
            raise VoscusValidationError("complete() requires a Run model, not a raw id")
        if status not in TERMINAL_RUN_STATUSES:
            raise VoscusValidationError("run completion status must be terminal")
        body: dict[str, Any] = {"status": status.value}
        if summary is not None:
            body["summary"] = summary
        response = self._transport.request(
            "PATCH", f"/runs/{run.run_id}", json=body,
            idempotency_key=idempotency_key or generate_idempotency_key(),
            project_id=self._scope(project_id),
        )
        return Run.from_response(response.body, meta=self._meta(response))

    def _scope(self, project_id: str | None) -> str | None:
        return project_id if project_id is not None else self._config.default_project_id
