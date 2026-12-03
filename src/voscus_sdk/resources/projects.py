"""Operator-authorized Projects resource.

Attached to :class:`~voscus_sdk.operator_client.VoscusOperatorClient` only, and
deliberately absent from the agent client: an agent that could create Projects
would reintroduce the implicit minting the Phase 2 contract removes
(docs/phase2-scope.md §10.2).

Reads here are **deployment-scoped** — an authenticated operator sees every
Project in the deployment. ``project_id`` selects the resource, not the
caller's authority.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.identifiers import generate_idempotency_key, path_segment
from voscus_sdk.models.projects import Project
from voscus_sdk.resources.base import Resource

__all__ = ["ProjectsResource"]


class _Unset:
    """Distinguishes an omitted argument from an explicit ``None``.

    ``PATCH /projects/{id}`` accepts ``"description": null`` to clear the field,
    so ``None`` is a meaningful *value* there, not an absence. A plain
    ``description: str | None = None`` default cannot express both, which is why
    a sentinel is needed rather than the usual ``is not None`` check.
    """

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<unset>"


_UNSET = _Unset()


def _query(params: Mapping[str, Any]) -> str:
    pairs = [f"{k}={v}" for k, v in params.items() if v is not None]
    return ("?" + "&".join(pairs)) if pairs else ""


class ProjectsResource(Resource):
    """Provision Projects and read them across the deployment."""

    def create(  # pylint: disable=too-many-arguments
        self, *, project_key: str, name: str, description: str | None = None,
        metadata: Mapping[str, Any] | None = None,
        grant_agent_ids: Sequence[str] = (),
        idempotency_key: str | None = None,
    ) -> Project:
        """Create a Project — ``POST /projects``.

        ``project_key`` is the caller-facing key agents will send; the server
        mints the durable ``project_id`` and returns it. ``grant_agent_ids``
        are the agents permitted to resolve the key — a Project with no grants
        is legal and simply unreachable by any agent.

        Idempotent: replaying the same key with the same intent returns the
        stored Project; reusing it for different intent is a ``409``.
        """
        if not isinstance(project_key, str) or not project_key.strip():
            raise VoscusValidationError("project_key must be a non-empty string")
        if not isinstance(name, str) or not name.strip():
            raise VoscusValidationError("name must be a non-empty string")
        payload: dict[str, Any] = {"project_key": project_key, "name": name}
        if description is not None:
            payload["description"] = description
        if metadata is not None:
            payload["metadata"] = dict(metadata)
        if grant_agent_ids:
            payload["grant_agent_ids"] = list(grant_agent_ids)
        response = self._transport.request(
            "POST", "/projects", json=payload,
            idempotency_key=idempotency_key or generate_idempotency_key(),
        )
        return self._parse_model(Project, response)

    def update(
        self, project_id: str, *, name: str | None = None,
        description: str | None | _Unset = _UNSET,
        metadata: Mapping[str, Any] | None = None,
    ) -> Project:
        """Update descriptive Project metadata -- ``PATCH /projects/{project_id}``.

        Only arguments you pass are sent, so omitting one leaves it untouched.
        ``description`` additionally distinguishes three states, because the
        server accepts JSON ``null`` there to clear the field::

            update(pid, name="x")              # description absent -- unchanged
            update(pid, description=None)      # "description": null -- cleared
            update(pid, description="text")    # "description": "text"

        ``name`` and ``metadata`` take no such sentinel, and the asymmetry is
        deliberate rather than an oversight: neither is nullable server-side (a
        name must be a non-empty string and metadata must be an object), so for
        them ``None`` genuinely does mean "omitted" and a third state would
        describe something the API cannot express.

        Carries no idempotency key: the operation converges on the same row when
        retried, and a body that changes nothing is a no-op server-side.

        ``project_id``, ``created_at``, ``created_by`` and ``status`` are not
        accepted -- identity is immutable and lifecycle state moves through
        :meth:`archive`.
        """
        payload: dict[str, Any] = {}
        if name is not None:
            if not isinstance(name, str) or not name.strip():
                raise VoscusValidationError("name must be a non-empty string")
            payload["name"] = name
        if not isinstance(description, _Unset):
            if description is not None and not isinstance(description, str):
                raise VoscusValidationError("description must be a string or null")
            payload["description"] = description
        if metadata is not None:
            payload["metadata"] = dict(metadata)
        if not payload:
            raise VoscusValidationError(
                "update requires at least one of name, description or metadata"
            )
        response = self._transport.request(
            "PATCH", f"/projects/{path_segment(project_id, field='project_id')}", json=payload,
        )
        return self._parse_model(Project, response)

    def archive(self, project_id: str) -> Project:
        """Archive a Project -- ``POST /projects/{project_id}/archive``.

        Retention, not deletion: no Session, Run, Action, Decision, approval or
        execution is removed, and every historical read keeps working. The one
        effect is that new Sessions are refused under this Project; Sessions
        already open keep their own lifecycle and are not cancelled.

        Idempotent -- archiving an archived Project returns it unchanged -- so
        no idempotency key is required.
        """
        response = self._transport.request(
            "POST", f"/projects/{path_segment(project_id, field='project_id')}/archive",
        )
        return self._parse_model(Project, response)

    def get(self, project_id: str) -> Project:
        """Fetch one Project by its durable id — ``GET /projects/{project_id}``."""
        response = self._transport.request(
            "GET", f"/projects/{path_segment(project_id, field='project_id')}",
        )
        return self._parse_model(Project, response)

    def list(self, *, limit: int | None = None, offset: int | None = None) -> list[Project]:
        """List every Project in the deployment — ``GET /projects``."""
        path = "/projects" + _query({"limit": limit, "offset": offset})
        response = self._transport.request("GET", path)
        return self._parse_list(Project, response, envelope="projects")
