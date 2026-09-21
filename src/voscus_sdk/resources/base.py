"""Shared base for resource classes.

Every resource is constructed with the transport and config, and builds a
:class:`~voscus_sdk.models.common.ResponseMeta` from a
:class:`~voscus_sdk.transport.http.TransportResponse` the same way, so response
metadata is consistent across resources.

ALL response interpretation goes through :meth:`Resource._parse`. That is not a
convenience — it is the single place a malformed answer becomes
:class:`~voscus_sdk.exceptions.VoscusInvalidResponseError` instead of leaking out
as a caller-side :class:`~voscus_sdk.exceptions.VoscusValidationError` or, worse,
as an empty list. A resource that hand-rolls its own envelope handling silently
reintroduces the bug this seam exists to remove.
"""

from __future__ import annotations

from typing import Any, Callable, Mapping, TypeVar

from voscus_sdk.config import ClientConfig
from voscus_sdk.exceptions import VoscusInvalidResponseError, VoscusValidationError
from voscus_sdk.models.common import Page, ResponseMeta
from voscus_sdk.transport.http import HttpTransport, TransportResponse

__all__ = ["Resource"]

_T = TypeVar("_T")


class Resource:
    """Base class holding the transport + config shared by all resources."""

    __slots__ = ("_transport", "_config")

    def __init__(self, transport: HttpTransport, config: ClientConfig) -> None:
        self._transport = transport
        self._config = config

    def _project_key(
        self, project_key: str | None = None, project_id: str | None = None,
    ) -> str | None:
        """Resolve the caller-facing Project LOOKUP KEY for a request.

        The value sent on the wire has never been a durable ``project_id`` — the
        server resolves it to one (docs/phase2-scope.md §10.6). ``project_id``
        is kept as a DEPRECATED alias so Phase 1 callers keep working.

        Supplying both with different values raises rather than silently
        picking one: two competing meanings for one concept is exactly the
        confusion this rename exists to end. Falls back to the client-wide
        default when neither is given.

        Defined once here — the four resources that each hand-rolled this
        fallback are the reason a rename touched four files instead of one.
        """
        if (
            project_key is not None
            and project_id is not None
            and project_key != project_id
        ):
            raise VoscusValidationError(
                "project_key and project_id disagree; project_id is a deprecated "
                "alias for project_key — pass only one"
            )
        explicit = project_key if project_key is not None else project_id
        if explicit is not None:
            return explicit
        return self._config.default_project_key

    @staticmethod
    def _meta(response: TransportResponse) -> ResponseMeta:
        raw = response.body if isinstance(response.body, dict) else {}
        return ResponseMeta(
            request_id=response.request_id,
            idempotency_key=response.idempotency_key,
            status_code=response.status_code,
            raw=raw,
        )

    def _parse(
        self,
        response: TransportResponse,
        parser: Callable[[Any, ResponseMeta], _T],
    ) -> _T:
        """Interpret a response body, typing every schema failure.

        ``parser`` receives ``(body, meta)`` and may build a single model, a
        list, or anything else — envelope handling included. Whatever it raises
        as a *validation* failure is re-raised as
        :class:`VoscusInvalidResponseError`, because on this side of the wire the
        fault is the server's, not the caller's.
        """
        try:
            return parser(response.body, self._meta(response))
        except VoscusValidationError as exc:
            raise VoscusInvalidResponseError(
                "The Voscus API returned an invalid response"
            ) from exc

    def _parse_model(self, model: Any, response: TransportResponse) -> Any:
        """Parse one ``from_response`` model through :meth:`_parse`."""
        return self._parse(
            response, lambda body, meta: model.from_response(body, meta=meta)
        )

    def _parse_page(
        self, model: Any, response: TransportResponse, *, envelope: str
    ) -> Page:
        """Parse ``{"<envelope>": [...], "next_cursor": ...}`` into a :class:`Page`.

        Goes through :meth:`_parse` like everything else -- a resource that
        hand-rolled its own envelope handling would reintroduce the bug that seam
        exists to remove.

        A missing ``next_cursor`` key is treated as ``None`` (the traversal
        ended), because a server predating the field genuinely has no next page
        to offer. A present-but-non-string value RAISES: that is a malformed
        response, not an absent one, and silently coercing it would strand the
        caller mid-traversal with no signal.
        """

        def _parse_page_body(body: Any, meta: ResponseMeta) -> Page:
            if not isinstance(body, Mapping):
                raise VoscusValidationError(f"{envelope} response must be a JSON object")
            items = body.get(envelope)
            if not isinstance(items, list):
                raise VoscusValidationError(
                    f"{envelope} response must contain a {envelope!r} list"
                )
            cursor = body.get("next_cursor")
            if cursor is not None and not isinstance(cursor, str):
                raise VoscusValidationError("next_cursor must be a string or null")
            return Page(
                items=tuple(model.from_response(item, meta=meta) for item in items),
                next_cursor=cursor,
                meta=meta,
            )

        return self._parse(response, _parse_page_body)

    def _parse_list(
        self, model: Any, response: TransportResponse, *, envelope: str
    ) -> list[Any]:
        """Parse a ``{"<envelope>": [...]}`` collection through :meth:`_parse`.

        A body that is not an object, or whose envelope key is absent or not a
        list, RAISES. It previously degraded to ``[]`` — which is
        indistinguishable from a genuine empty result and is exactly the silent
        inference the outage contract forbids.
        """

        def _parse_items(body: Any, meta: ResponseMeta) -> list[Any]:
            if not isinstance(body, Mapping):
                raise VoscusValidationError(
                    f"{envelope} response must be a JSON object"
                )
            items = body.get(envelope)
            if not isinstance(items, list):
                raise VoscusValidationError(
                    f"{envelope} response must contain a {envelope!r} list"
                )
            return [model.from_response(item, meta=meta) for item in items]

        return self._parse(response, _parse_items)
