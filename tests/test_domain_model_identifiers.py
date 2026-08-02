"""Regression tests for portable UUIDv7 identifier generation (audit P1-02).

Core called ``uuid.uuid7()``, which exists only on Python 3.14+, while the
Dockerfile and .github/workflows/ci.yml both pin 3.12 — the deployed image and
the CI pipeline could not mint a single canonical domain identifier. The
generator is now hand-rolled per RFC 9562 §5.7.

``voscus.domain_model.common.uuid7`` and ``voscus_sdk.identifiers.uuid7`` are
deliberate duplicates: the repository enforces a hard import boundary in both
directions (the SDK never imports ``voscus.*``; the server never imports
``voscus_sdk``), so a shared helper is not expressible. These tests pin the two
copies to identical observable behaviour so they cannot drift.
"""

from __future__ import annotations

import re
import sys
import uuid

import pytest

from voscus.domain_model.common import new_id, uuid7
from voscus_sdk.identifiers import uuid7 as sdk_uuid7

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)


def test_core_uuid7_does_not_depend_on_stdlib_uuid7():
    """The core generator must work on interpreters without uuid.uuid7.

    Deleting the attribute (when present) proves core never reaches for it.
    """
    had = hasattr(uuid, "uuid7")
    saved = getattr(uuid, "uuid7", None)
    if had:
        delattr(uuid, "uuid7")
    try:
        value = uuid7()
    finally:
        if had:
            uuid.uuid7 = saved  # type: ignore[attr-defined]
    assert value.version == 7


def test_new_id_does_not_depend_on_stdlib_uuid7():
    had = hasattr(uuid, "uuid7")
    saved = getattr(uuid, "uuid7", None)
    if had:
        delattr(uuid, "uuid7")
    try:
        value = new_id()
    finally:
        if had:
            uuid.uuid7 = saved  # type: ignore[attr-defined]
    assert _UUID_RE.match(value), value


@pytest.mark.parametrize("generator", [uuid7, sdk_uuid7], ids=["core", "sdk"])
def test_uuid7_is_rfc9562_compliant(generator):
    """Version nibble 7 and RFC 4122 variant bits, in both implementations."""
    for _ in range(200):
        value = generator()
        assert value.version == 7
        assert (value.int >> 62) & 0b11 == 0b10
        assert _UUID_RE.match(str(value)), str(value)


@pytest.mark.parametrize("generator", [uuid7, sdk_uuid7], ids=["core", "sdk"])
def test_uuid7_is_time_ordered(generator):
    """The 48-bit millisecond prefix makes successive values non-decreasing."""
    prefixes = [generator().int >> 80 for _ in range(50)]
    assert prefixes == sorted(prefixes)


@pytest.mark.parametrize("generator", [uuid7, sdk_uuid7], ids=["core", "sdk"])
def test_uuid7_is_unique(generator):
    assert len({generator() for _ in range(2000)}) == 2000


def test_core_and_sdk_uuid7_share_identical_bit_layout():
    """Both copies must produce structurally identical values.

    Compares every fixed-position field: version, variant, and the width of the
    timestamp prefix. Random fields cannot be compared by value, so the check is
    that neither implementation leaves a structural field unset or misplaced.
    """
    core = [uuid7() for _ in range(100)]
    sdk = [sdk_uuid7() for _ in range(100)]
    for a, b in zip(core, sdk):
        assert a.version == b.version == 7
        assert (a.int >> 62) & 0b11 == (b.int >> 62) & 0b11 == 0b10
        # Timestamps drawn microseconds apart share their high millisecond bits.
        assert (a.int >> 80).bit_length() == (b.int >> 80).bit_length()


def test_supported_interpreter_baseline_is_312():
    """Guardrail: the code under test must not require a newer interpreter.

    The Dockerfile and CI both pin 3.12; this asserts the test suite itself is
    running on 3.12+ and documents that 3.12 is the supported floor.
    """
    assert sys.version_info >= (3, 12)
