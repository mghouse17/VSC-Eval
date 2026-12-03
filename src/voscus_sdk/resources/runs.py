"""Live authenticated Runs HTTP resource."""

from __future__ import annotations

from typing import Any, Mapping

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.identifiers import generate_idempotency_key, path_segment
from voscus_sdk.models.runs import TERMINAL_RUN_STATUSES, Run, RunStatus
from voscus_sdk.models.sessions import Session
from voscus_sdk.resources.base import Resource
from voscus_sdk.version import __version__

__all__ = ["RunsResource"]

# The server's reserved provenance namespace. Spelled out here rather than
# imported from the server package: the SDK is a standalone client and must not
# depend on ``voscus.*`` server modules. Kept in sync by
# tests/sdk/test_runs_provenance.py, which asserts the two agree.
_SDK_VERSION_KEY = "voscus.sdk_version"


class RunsResource(Resource):
    """Create, fetch, and terminally complete persisted runs."""

    def start(  # pylint: disable=too-many-arguments
        self, *, session: Session, objective: str,
        metadata: Mapping[str, Any] | None = None,
        idempotency_key: str | None = None, project_key: str | None = None,
        project_id: str | None = None,
    ) -> Run:
        if not isinstance(session, Session):
            raise VoscusValidationError("start() requires a Session model, not a raw id")
        if not isinstance(objective, str) or not objective.strip():
            raise VoscusValidationError("objective must be a non-empty string")
        response = self._transport.request(
            "POST", f"/sessions/{path_segment(session.session_id, field='session_id')}/runs",
            json={"objective": objective, "metadata": self._with_sdk_version(metadata)},
            idempotency_key=idempotency_key or generate_idempotency_key(),
            project_key=self._project_key(project_key, project_id),
        )
        return self._parse_model(Run, response)

    @staticmethod
    def _with_sdk_version(metadata: Mapping[str, Any] | None) -> dict[str, Any]:
        """Caller metadata plus this SDK's own version.

        The reserved key is written LAST, so a caller-supplied
        ``voscus.sdk_version`` is overwritten rather than transmitted. That is
        the whole of "the SDK owns this key": over HTTP the server cannot tell an
        SDK-set value from a hand-typed one, so the guarantee that can actually
        be made is that every request *this client* issues carries the real
        version. The server treats the value as self-reported provenance and
        never uses it for a decision, which is why that is enough.

        Every other key the caller supplied is preserved untouched -- including
        ``voscus.framework`` and ``voscus.environment``, which the SDK does not
        populate: there is no framework adapter here to know the answer, and the
        environment is a logical label only the caller can state.
        """
        merged = dict(metadata or {})
        merged[_SDK_VERSION_KEY] = __version__
        return merged

    def get(self, run_id: str, *, project_key: str | None = None,
            project_id: str | None = None) -> Run:
        response = self._transport.request(
            "GET", f"/runs/{path_segment(run_id, field='run_id')}",
            project_key=self._project_key(project_key, project_id),
        )
        return self._parse_model(Run, response)

    def complete(  # pylint: disable=too-many-arguments
        self, run: Run, *, status: RunStatus, summary: str | None = None,
        idempotency_key: str | None = None, project_key: str | None = None,
        project_id: str | None = None,
    ) -> Run:
        if not isinstance(run, Run):
            raise VoscusValidationError("complete() requires a Run model, not a raw id")
        if status not in TERMINAL_RUN_STATUSES:
            raise VoscusValidationError("run completion status must be terminal")
        body: dict[str, Any] = {"status": status.value}
        if summary is not None:
            body["summary"] = summary
        response = self._transport.request(
            "PATCH", f"/runs/{path_segment(run.run_id, field='run_id')}", json=body,
            idempotency_key=idempotency_key or generate_idempotency_key(),
            project_key=self._project_key(project_key, project_id),
        )
        return self._parse_model(Run, response)
