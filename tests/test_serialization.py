"""Tests for the shared JsonSerializable mixin base contract (Task 4.7)."""

from __future__ import annotations

import pytest

from voscus.engine.serialization import JsonSerializable


class _BareSerializable(JsonSerializable):
    """A subclass that overrides nothing — exercises the base stubs."""


def test_base_to_dict_raises_not_implemented():
    with pytest.raises(NotImplementedError, match="to_dict"):
        _BareSerializable().to_dict()


def test_base_from_dict_raises_not_implemented():
    with pytest.raises(NotImplementedError, match="from_dict"):
        _BareSerializable.from_dict({})


def test_to_json_delegates_to_to_dict():
    class _Doc(JsonSerializable):
        def to_dict(self):
            return {"a": 1, "b": [2, 3]}

    assert _Doc().to_json() == '{"a": 1, "b": [2, 3]}'


def test_from_json_delegates_to_from_dict():
    class _Doc(JsonSerializable):
        def __init__(self, value):
            self.value = value

        @classmethod
        def from_dict(cls, data):
            return cls(data["value"])

    restored = _Doc.from_json('{"value": 42}')
    assert restored.value == 42
