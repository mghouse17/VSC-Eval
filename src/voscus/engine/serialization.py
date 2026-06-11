"""Shared JSON serialization mixin for Voscus engine dataclasses."""

from __future__ import annotations

import json
from typing import Any, TypeVar

T = TypeVar("T", bound="JsonSerializable")


class JsonSerializable:
    """Mixin that provides to_json / from_json by delegating to to_dict / from_dict.

    Subclasses must implement to_dict() and, for full round-trip support, from_dict().
    Classes that are output-only (no from_dict) inherit a from_json that raises
    NotImplementedError at call time — acceptable because callers never reconstruct them
    from JSON directly.
    """

    def to_dict(self) -> dict[str, Any]:
        raise NotImplementedError(f"{type(self).__name__}.to_dict() is not implemented")

    @classmethod
    def from_dict(cls: type[T], data: dict[str, Any]) -> T:
        raise NotImplementedError(f"{cls.__name__}.from_dict() is not implemented")

    def to_json(self) -> str:
        """Serialize to a JSON string."""
        return json.dumps(self.to_dict())

    @classmethod
    def from_json(cls: type[T], json_str: str) -> T:
        """Deserialize from a JSON string."""
        return cls.from_dict(json.loads(json_str))
