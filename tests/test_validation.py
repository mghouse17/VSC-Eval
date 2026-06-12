"""Direct unit tests for shared validation helpers."""

import pytest

from voscus.engine.validation import (
    ensure_mapping,
    reject_unknown_keys,
    require_keys,
    validate_non_empty_string,
    validate_non_negative_int,
)


class _E(ValueError):
    """Sentinel error type for verifying error_type forwarding."""


# ---------------------------------------------------------------------------
# validate_non_negative_int
# ---------------------------------------------------------------------------


def test_non_negative_int_accepts_zero():
    validate_non_negative_int("x", 0, _E)


def test_non_negative_int_accepts_positive():
    validate_non_negative_int("x", 999, _E)


def test_non_negative_int_rejects_negative():
    with pytest.raises(_E, match="must be >= 0"):
        validate_non_negative_int("x", -1, _E)


def test_non_negative_int_rejects_float():
    with pytest.raises(_E, match="must be an int"):
        validate_non_negative_int("x", 1.5, _E)


def test_non_negative_int_rejects_bool_true():
    with pytest.raises(_E, match="got bool"):
        validate_non_negative_int("x", True, _E)


def test_non_negative_int_rejects_bool_false():
    with pytest.raises(_E, match="got bool"):
        validate_non_negative_int("x", False, _E)


def test_non_negative_int_rejects_string():
    with pytest.raises(_E, match="must be an int"):
        validate_non_negative_int("x", "10", _E)


def test_non_negative_int_rejects_none():
    with pytest.raises(_E, match="must be an int"):
        validate_non_negative_int("x", None, _E)


def test_non_negative_int_error_includes_field_name():
    with pytest.raises(_E, match="my_field"):
        validate_non_negative_int("my_field", -5, _E)


def test_non_negative_int_raises_correct_error_type():
    class _Custom(ValueError):
        pass

    with pytest.raises(_Custom):
        validate_non_negative_int("x", -1, _Custom)


# ---------------------------------------------------------------------------
# validate_non_empty_string
# ---------------------------------------------------------------------------


def test_non_empty_string_returns_stripped():
    assert validate_non_empty_string("n", "  hello  ", _E) == "hello"


def test_non_empty_string_accepts_no_surrounding_whitespace():
    assert validate_non_empty_string("n", "word", _E) == "word"


def test_non_empty_string_rejects_blank():
    with pytest.raises(_E, match="non-empty"):
        validate_non_empty_string("n", "   ", _E)


def test_non_empty_string_rejects_empty_string():
    with pytest.raises(_E, match="non-empty"):
        validate_non_empty_string("n", "", _E)


def test_non_empty_string_rejects_int():
    with pytest.raises(_E, match="must be a string"):
        validate_non_empty_string("n", 42, _E)


def test_non_empty_string_rejects_none():
    with pytest.raises(_E, match="must be a string"):
        validate_non_empty_string("n", None, _E)


def test_non_empty_string_error_includes_field_name():
    with pytest.raises(_E, match="policy_name"):
        validate_non_empty_string("policy_name", "", _E)


# ---------------------------------------------------------------------------
# ensure_mapping
# ---------------------------------------------------------------------------


def test_ensure_mapping_accepts_dict():
    ensure_mapping("ctx", {"key": "val"}, _E)


def test_ensure_mapping_accepts_empty_dict():
    ensure_mapping("ctx", {}, _E)


def test_ensure_mapping_rejects_list():
    with pytest.raises(_E, match="must be a dictionary"):
        ensure_mapping("ctx", [1, 2], _E)


def test_ensure_mapping_rejects_none():
    with pytest.raises(_E, match="must be a dictionary"):
        ensure_mapping("ctx", None, _E)


def test_ensure_mapping_rejects_string():
    with pytest.raises(_E, match="must be a dictionary"):
        ensure_mapping("ctx", "not-a-dict", _E)


def test_ensure_mapping_error_includes_name():
    with pytest.raises(_E, match="MyModel"):
        ensure_mapping("MyModel", [], _E)


# ---------------------------------------------------------------------------
# require_keys
# ---------------------------------------------------------------------------


def test_require_keys_passes_when_all_present():
    require_keys({"a": 1, "b": 2}, ("a", "b"), "Thing", _E)


def test_require_keys_passes_with_extra_keys():
    require_keys({"a": 1, "b": 2, "c": 3}, ("a",), "Thing", _E)


def test_require_keys_raises_for_single_missing_key():
    with pytest.raises(_E, match="Missing required"):
        require_keys({"a": 1}, ("a", "b"), "Thing", _E)


def test_require_keys_raises_for_all_missing():
    with pytest.raises(_E, match="Missing required"):
        require_keys({}, ("x", "y"), "Thing", _E)


def test_require_keys_error_includes_scope():
    with pytest.raises(_E, match="MySchema"):
        require_keys({}, ("required_field",), "MySchema", _E)


def test_require_keys_error_includes_missing_field_name():
    with pytest.raises(_E, match="required_field"):
        require_keys({}, ("required_field",), "T", _E)


# ---------------------------------------------------------------------------
# reject_unknown_keys
# ---------------------------------------------------------------------------


def test_reject_unknown_keys_passes_for_allowed_keys():
    reject_unknown_keys({"a": 1, "b": 2}, frozenset({"a", "b", "c"}), "T", _E)


def test_reject_unknown_keys_passes_for_empty_dict():
    reject_unknown_keys({}, frozenset({"a", "b"}), "T", _E)


def test_reject_unknown_keys_raises_for_extra_key():
    with pytest.raises(_E, match="Unknown"):
        reject_unknown_keys({"a": 1, "z": 9}, frozenset({"a"}), "T", _E)


def test_reject_unknown_keys_error_includes_unknown_field_name():
    with pytest.raises(_E, match="bad_key"):
        reject_unknown_keys({"bad_key": 1}, frozenset(), "T", _E)


def test_reject_unknown_keys_error_includes_scope():
    with pytest.raises(_E, match="MyModel"):
        reject_unknown_keys({"x": 1}, frozenset(), "MyModel", _E)
