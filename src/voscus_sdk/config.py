"""Immutable client configuration for the Voscus SDK.

:class:`ClientConfig` is a frozen dataclass validated at construction. The
``api_key`` is excluded from ``repr`` (``field(repr=False)``) and from
:meth:`ClientConfig.redacted_dict`, so the secret can never leak through logging
a config object, an f-string, or a serialized diagnostic dump.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from typing import Any

from voscus_sdk.exceptions import VoscusConfigError

__all__ = ["ClientConfig", "DEFAULT_USER_AGENT"]

DEFAULT_USER_AGENT = "voscus-sdk/0.1 (+httpx)"

# Recognized (non-enforced) key prefixes. v0.1 accepts ANY non-empty key; these
# only drive an optional debug hint — never validation and never the value.
_RECOGNIZED_KEY_PREFIXES = ("vsk_test_", "vsk_live_")


@dataclass(frozen=True)
class ClientConfig:  # pylint: disable=too-many-instance-attributes
    """Validated, immutable configuration for :class:`~voscus_sdk.client.VoscusClient`.

    ``api_key`` is stored but never rendered: it is ``repr=False`` and omitted
    from :meth:`redacted_dict`. Lenient key policy — any non-empty string is
    accepted (no ``vsk_*`` prefix requirement in v0.1).
    """

    api_key: str = field(repr=False)
    base_url: str
    timeout: float = 30.0
    max_retries: int = 2
    default_project_key: str | None = None
    default_project_id: str | None = None  # DEPRECATED alias for default_project_key
    user_agent: str = DEFAULT_USER_AGENT
    log_payloads: bool = False
    base_delay: float = 0.25
    max_delay: float = 4.0

    def __post_init__(self) -> None:
        if not isinstance(self.api_key, str) or not self.api_key.strip():
            raise VoscusConfigError("api_key must be a non-empty string")
        if not isinstance(self.base_url, str) or not self.base_url.strip():
            raise VoscusConfigError("base_url must be a non-empty string")
        # Normalize: strip a trailing slash so path joins are predictable.
        object.__setattr__(self, "base_url", self.base_url.strip().rstrip("/"))
        if not isinstance(self.timeout, (int, float)) or self.timeout <= 0:
            raise VoscusConfigError("timeout must be a positive number")
        if not isinstance(self.max_retries, int) or self.max_retries < 0:
            raise VoscusConfigError("max_retries must be a non-negative integer")
        if self.base_delay <= 0 or self.max_delay <= 0:
            raise VoscusConfigError("base_delay and max_delay must be positive")
        if self.max_delay < self.base_delay:
            raise VoscusConfigError("max_delay must be >= base_delay")
        # project_key vs project_id: the value sent with a request is a
        # caller-facing LOOKUP KEY that the server resolves to a durable
        # project_id. It has never been a project_id itself, despite the old
        # name and the X-Voscus-Project-ID header (docs/phase2-scope.md §10.6).
        # ``default_project_id`` remains accepted as a deprecated alias so
        # Phase 1 callers keep working; supplying both with DIFFERENT values is
        # refused rather than silently resolved one way.
        for name, value in (
            ("default_project_key", self.default_project_key),
            ("default_project_id", self.default_project_id),
        ):
            if value is not None and not isinstance(value, str):
                raise VoscusConfigError(f"{name} must be a string or None")
        if (
            self.default_project_key is not None
            and self.default_project_id is not None
            and self.default_project_key != self.default_project_id
        ):
            raise VoscusConfigError(
                "default_project_key and default_project_id disagree; "
                "default_project_id is a deprecated alias — set only one"
            )
        if self.default_project_key is None and self.default_project_id is not None:
            object.__setattr__(self, "default_project_key", self.default_project_id)

    def has_recognized_key_prefix(self) -> bool:
        """Return True if the key uses a recognized ``vsk_*`` prefix.

        Purely informational (drives an optional debug log in the client). The
        key value itself is never returned or logged.
        """
        return self.api_key.startswith(_RECOGNIZED_KEY_PREFIXES)

    def redacted_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly dict of the config with ``api_key`` omitted.

        Safe to log or serialize for diagnostics — the secret is never present.
        """
        return {
            f.name: getattr(self, f.name)
            for f in fields(self)
            if f.name != "api_key"
        }
