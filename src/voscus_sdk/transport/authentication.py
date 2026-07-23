"""Bearer authentication header construction.

:class:`BearerAuth` holds the API key privately and exposes only the finished
``Authorization: Bearer <key>`` header. Its ``__repr__`` and ``__slots__`` are
arranged so the key never appears in a repr, a traceback frame dump, or a
logged object.
"""

from __future__ import annotations

__all__ = ["BearerAuth", "AUTHORIZATION_HEADER"]

AUTHORIZATION_HEADER = "Authorization"


class BearerAuth:
    """Builds the canonical ``Authorization: Bearer <key>`` header.

    The key is stored in a single private slot and is never rendered. Only
    :meth:`apply` (which writes the header into a caller-owned dict) exposes it,
    and only into the outgoing request headers — never into logs.
    """

    __slots__ = ("_api_key",)

    def __init__(self, api_key: str) -> None:
        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("api_key must be a non-empty string")
        self._api_key = api_key

    def header_value(self) -> str:
        """Return the ``Bearer <key>`` header value."""
        return f"Bearer {self._api_key}"

    def apply(self, headers: dict[str, str]) -> None:
        """Set the Authorization header on ``headers`` in place."""
        headers[AUTHORIZATION_HEADER] = self.header_value()

    def __repr__(self) -> str:
        # Never render the key.
        return "BearerAuth(api_key=***)"
