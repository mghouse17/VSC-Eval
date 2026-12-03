"""Fail-closed decoding of a Decision's persisted overall risk.

One decoder, shared. This validation lived as two private helpers inside
``voscus.db.service``; the Chunk C read model needs the same rule, and a second
copy would be a second place for the range, the type check and the non-finite
guard to drift. A drift here does not raise — it silently classifies a corrupt
value into a risk band, which is the one outcome a governance record must never
produce.

**Every rejection is fail-closed, never a default.** A stored value that cannot
be validated raises rather than being read as ``low``: an unreadable risk is not
a small risk. The distinction that *is* preserved is between **absent** and
**invalid** — a Decision that simply carries no ``overall_risk`` returns
``None``, which matches no risk band and is not an error.

``json.loads`` accepts ``NaN``, ``Infinity`` and ``-Infinity`` by default (a
non-standard extension), so a corrupted stored value could otherwise parse to a
"valid" float undetected. ``math.isfinite`` plus the canonical ``[0, 1]`` range
check close that gap.

The two checks **overlap today**: ``0.0 <= x <= 1.0`` is already false for
``inf``, ``-inf`` and ``NaN``, so the range test alone would reject all three and
``math.isfinite`` catches nothing extra. It is kept deliberately rather than
trimmed — it states the intent the range check only implies, and it is what
still holds if the canonical range is ever widened or made open-ended. No test
can distinguish its presence, which is recorded here so a future reader does not
mistake that for missing coverage.
"""

from __future__ import annotations

import json
import math
from typing import Any, Mapping

__all__ = ["InvalidStoredRiskError", "parse_overall_risk", "overall_risk_from_decoded"]


class InvalidStoredRiskError(ValueError):
    """A persisted risk-score blob is not readable as a canonical risk value."""


def overall_risk_from_decoded(decoded: Mapping[str, Any]) -> float | None:
    """Validate and extract ``overall_risk`` from an ALREADY-DECODED mapping.

    Split from :func:`parse_overall_risk` so callers that already hold a decoded
    dict -- comparing an audit-native snapshot against a joined one, say -- do
    not re-parse the JSON text.
    """
    value = decoded.get("overall_risk")
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InvalidStoredRiskError("Stored overall risk is invalid")
    numeric_value = float(value)
    if not math.isfinite(numeric_value) or not 0.0 <= numeric_value <= 1.0:
        raise InvalidStoredRiskError("Stored overall risk is invalid")
    return numeric_value


def parse_overall_risk(risk_scores_json: str) -> float | None:
    """Fail-closed decode of the persisted ``overall_risk`` value.

    Returns ``None`` when the key is absent, a float in ``[0, 1]`` when it is
    valid, and raises :class:`InvalidStoredRiskError` for every other shape --
    malformed JSON, a non-object document, a boolean, a non-finite number, or a
    value outside the canonical range.
    """
    try:
        decoded = json.loads(risk_scores_json)
    except (TypeError, json.JSONDecodeError) as exc:
        raise InvalidStoredRiskError("Stored risk scores are invalid") from exc
    if not isinstance(decoded, dict):
        raise InvalidStoredRiskError("Stored risk scores are invalid")
    return overall_risk_from_decoded(decoded)
