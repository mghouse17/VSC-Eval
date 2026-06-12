"""Small shared validation helpers for engine deserialization."""

from __future__ import annotations

from typing import Any


def validate_non_negative_int(name: str, value: Any, error_type: type[ValueError]) -> None:
    """Raise error_type if value is a bool, not an int, or is negative."""
    if isinstance(value, bool):
        raise error_type(f"{name} must be an int, got bool")
    if not isinstance(value, int):
        raise error_type(f"{name} must be an int, got {type(value).__name__!r}")
    if value < 0:
        raise error_type(f"{name} must be >= 0")


def validate_non_empty_string(name: str, value: Any, error_type: type[ValueError]) -> str:
    """Return stripped string or raise error_type when value is not a non-empty string."""
    if not isinstance(value, str):
        raise error_type(f"{name} must be a string")
    stripped = value.strip()
    if not stripped:
        raise error_type(f"{name} must be a non-empty string")
    return stripped


def ensure_mapping(name: str, value: Any, error_type: type[ValueError]) -> None:
    """Raise a domain error when value is not a dictionary."""
    if not isinstance(value, dict):
        raise error_type(f"{name} must be a dictionary")


def require_keys(
    data: dict[str, Any],
    keys: list[str] | tuple[str, ...],
    scope: str,
    error_type: type[ValueError],
) -> None:
    """Raise a domain error when required dictionary keys are missing."""
    missing = [key for key in keys if key not in data]
    if missing:
        raise error_type(f"Missing required {scope} field(s): {', '.join(missing)}")


def reject_unknown_keys(
    data: dict[str, Any],
    allowed_keys: frozenset[str],
    scope: str,
    error_type: type[ValueError],
) -> None:
    """Raise a domain error when a dictionary contains fields outside the schema."""
    unknown = sorted(set(data) - allowed_keys)
    if unknown:
        raise error_type(f"Unknown {scope} field(s): {', '.join(unknown)}")
