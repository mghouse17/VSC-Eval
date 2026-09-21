"""Shared model primitives: response metadata and parse helpers.

Parsing is deliberately strict for *required* enums (unknown values raise
:class:`~voscus_sdk.exceptions.VoscusValidationError` rather than being silently
coerced) and lenient for *optional*/unknown fields (preserved verbatim inside a
model's ``raw`` mapping). Datetimes are parsed to timezone-aware UTC.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Mapping, Type, TypeVar

from voscus_sdk.exceptions import VoscusValidationError

__all__ = ["ResponseMeta", "parse_datetime", "parse_enum", "as_mapping"]

_E = TypeVar("_E", bound=Enum)


@dataclass(frozen=True, slots=True)
class ResponseMeta:
    """Transport-level metadata attached to every parsed response model.

    ``raw`` is the full decoded JSON body, so callers can always reach fields the
    typed model does not surface.
    """

    request_id: str | None
    idempotency_key: str | None
    status_code: int
    raw: Mapping[str, Any]


def as_mapping(value: Any, *, field: str) -> Mapping[str, Any]:
    """Return ``value`` if it is a mapping, else raise a validation error."""
    if not isinstance(value, Mapping):
        raise VoscusValidationError(f"{field} must be a JSON object")
    return value


def parse_datetime(value: Any, *, field: str, allow_none: bool = True) -> datetime | None:
    """Parse an ISO-8601 string (or ``None``) into a tz-aware UTC datetime.

    A trailing ``Z`` is accepted. Naive datetimes are assumed UTC. Unknown types
    or unparseable strings raise :class:`VoscusValidationError`.
    """
    if value is None:
        if allow_none:
            return None
        raise VoscusValidationError(f"{field} is required")
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise VoscusValidationError(
                f"{field} must be an ISO 8601 datetime string"
            ) from exc
        return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)
    raise VoscusValidationError(f"{field} must be an ISO 8601 datetime string or null")


def parse_enum(
    enum_cls: Type[_E],
    value: Any,
    *,
    field: str,
    allow_none: bool = False,
) -> _E | None:
    """Parse ``value`` into a member of ``enum_cls``.

    Required enums reject unknown values: an unrecognized string (for example a
    ``DecisionOutcome`` of ``"REQUIRE_APPROVAL"``, or an ``ExecutionStatus`` the
    SDK does not know) raises :class:`VoscusValidationError` instead of being
    silently dropped. ``None`` is accepted only when ``allow_none`` is set.
    """
    if value is None:
        if allow_none:
            return None
        raise VoscusValidationError(f"{field} is required")
    if isinstance(value, enum_cls):
        return value
    if isinstance(value, str):
        try:
            return enum_cls(value)
        except ValueError:
            pass
    allowed = ", ".join(sorted(str(m.value) for m in enum_cls))
    raise VoscusValidationError(
        f"{field} must be one of: {allowed} (got {value!r})"
    )


@dataclass(frozen=True, slots=True)
class Page:
    """One page of a keyset-paginated listing.

    ``next_cursor`` is an **opaque server token**. Pass it back verbatim as the
    next request's ``cursor``; never parse it, construct it, or reuse it against
    a different query. The server binds each token to its query kind, scope and
    normalized filters and refuses a mismatch, so a token from one listing is not
    a shortcut into another.

    ``next_cursor is None`` means the traversal is complete. That is a real
    signal rather than an inference: the server over-fetches by one row to answer
    it, so a page that exactly fills ``limit`` still reports no next page.
    """

    items: tuple[Any, ...]
    next_cursor: str | None
    meta: ResponseMeta | None = None

    def __iter__(self):
        return iter(self.items)

    def __len__(self) -> int:
        return len(self.items)

    @property
    def has_more(self) -> bool:
        return self.next_cursor is not None
