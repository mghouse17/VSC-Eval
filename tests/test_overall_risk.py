"""The shared risk decoder, and proof that extracting it changed nothing.

`voscus.domain.risk` holds validation that used to live as two private helpers
inside `voscus.db.service`. Two consumers now share it — the existing
`DatabaseService` and the Chunk C read model — because a second copy would be a
second place for the range, the type check and the non-finite guard to drift,
and a drift here does not raise. It silently classifies a corrupt value into a
risk band, which is the one outcome a governance record must never produce.

Every rejection is **fail-closed, never a default**: an unreadable risk is not a
small risk. The one distinction preserved is between *absent* (legal, `None`,
matches no band) and *invalid* (raises).
"""

from __future__ import annotations

import json
import math

import pytest

from voscus.db.service import _overall_risk_from_decoded, _overall_risk_from_json
from voscus.db.store import DatabaseError
from voscus.domain.risk import (
    InvalidStoredRiskError,
    overall_risk_from_decoded,
    parse_overall_risk,
)

# Every shape the decoder must classify, with its expected outcome.
# "raise" means fail closed; a float means accepted; None means legitimately absent.
CASES = [
    ('{"overall_risk": 0.0}', 0.0),
    ('{"overall_risk": 1.0}', 1.0),
    ('{"overall_risk": 0.85}', 0.85),
    ('{"overall_risk": 1}', 1.0),
    ('{"overall_risk": 0}', 0.0),
    ('{"other": 1}', None),
    ('{"overall_risk": null}', None),
    ('{}', None),
    ('{"overall_risk": true}', "raise"),
    ('{"overall_risk": false}', "raise"),
    ('{"overall_risk": "0.5"}', "raise"),
    ('{"overall_risk": 1.5}', "raise"),
    ('{"overall_risk": -0.1}', "raise"),
    ('{"overall_risk": 1e999}', "raise"),
    ('{"overall_risk": -1e999}', "raise"),
    ('{"overall_risk": NaN}', "raise"),
    ('{not json', "raise"),
    ('[1, 2]', "raise"),
    ('"a string"', "raise"),
    ('null', "raise"),
    ('', "raise"),
]


@pytest.mark.parametrize("blob,expected", CASES)
def test_the_shared_decoder_classifies_every_shape(blob, expected):
    if expected == "raise":
        with pytest.raises(InvalidStoredRiskError):
            parse_overall_risk(blob)
    else:
        assert parse_overall_risk(blob) == expected


@pytest.mark.parametrize("blob,expected", CASES)
def test_the_extraction_preserved_the_database_services_behaviour(blob, expected):
    """The characterization test: same inputs, same outcomes, same error type.

    ``DatabaseError`` is preserved deliberately -- callers inside ``service.py``
    already catch it, so translating rather than propagating keeps the
    extraction a move rather than a change of contract.
    """
    if expected == "raise":
        with pytest.raises(DatabaseError):
            _overall_risk_from_json(blob)
    else:
        assert _overall_risk_from_json(blob) == expected


def test_a_boolean_is_refused_rather_than_coerced_to_one():
    """``isinstance(True, int)`` is true in Python, and SQLite's ``json_extract``
    returns ``1`` for a JSON ``true`` -- so both sides need the explicit guard,
    or ``{"overall_risk": true}`` silently reads as maximum risk."""
    with pytest.raises(InvalidStoredRiskError):
        parse_overall_risk('{"overall_risk": true}')


def test_a_non_finite_value_is_refused():
    """``json.loads`` accepts NaN/Infinity by default, a non-standard extension.

    Without ``math.isfinite`` a corrupted value parses to a "valid" float and
    then compares false against every band bound, silently vanishing from
    filtered results.
    """
    decoded = json.loads('{"overall_risk": 1e999}')
    assert math.isinf(decoded["overall_risk"])

    with pytest.raises(InvalidStoredRiskError):
        overall_risk_from_decoded(decoded)


def test_absent_and_invalid_are_different_outcomes():
    """A Decision with no risk is legal; one with a corrupt risk is not."""
    assert parse_overall_risk('{"other": 1}') is None
    with pytest.raises(InvalidStoredRiskError):
        parse_overall_risk('{"overall_risk": "high"}')


def test_the_decoded_and_text_entry_points_agree():
    """Two entry points, one rule -- the reason they are in one module."""
    for blob, expected in CASES:
        try:
            decoded = json.loads(blob)
        except (TypeError, json.JSONDecodeError):
            continue  # only the text path can see malformed JSON
        if not isinstance(decoded, dict):
            continue
        if expected == "raise":
            with pytest.raises(InvalidStoredRiskError):
                overall_risk_from_decoded(decoded)
        else:
            assert overall_risk_from_decoded(decoded) == expected


def test_an_invalid_risk_never_defaults_to_low():
    """Fail closed, explicitly: the failure mode this decoder exists to prevent."""
    from voscus.domain_model.decision import risk_level_for_score  # noqa: PLC0415

    assert risk_level_for_score(0.0) == "low"
    with pytest.raises(InvalidStoredRiskError):
        parse_overall_risk('{"overall_risk": "not a number"}')
