"""Software-domain blast-radius calculator for Voscus Core.

Produces a deterministic SoftwareBlastRadius from an Action using heuristics
derived from ConnectorObservation and action structural fields. No LLMs, ML
models, external APIs, database calls, or network access.

Trust boundary: risk-relevant fields (services, files_changed, target_files,
users_affected, critical, is_reversible, recovery_time_minutes) come ONLY from
ConnectorObservation or action structural fields — never from action.payload.
This holds without exception: payload file paths are never read, even when no
observation is provided.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, NamedTuple

from voscus.engine.action_schema import Action
from voscus.engine.connector_observation import ConnectorObservation
from voscus.engine.serialization import JsonSerializable
from voscus.engine.validation import (
    ensure_mapping,
    reject_unknown_keys,
    require_keys,
    validate_non_negative_int,
)

BLAST_RADIUS_VERSION = "1.0"

_ALLOWED_SCOPES = frozenset({"local", "team", "organization", "critical"})
_ALLOWED_RECOVERY_DIFFICULTIES = frozenset({"trivial", "easy", "hard", "impossible"})
_ALLOWED_CALCULATION_SOURCES = frozenset({"heuristic"})
_SOFTWARE_BLAST_RADIUS_FIELDS = frozenset(
    {
        "scope",
        "affected_systems",
        "affected_users",
        "is_reversible",
        "recovery_difficulty",
        "recovery_time_minutes",
        "human_summary",
        "version",
        "calculation_source",
    }
)
_DIFFICULTY_MAP: dict[str, str] = {
    "easy": "easy",
    "medium": "easy",
    "hard": "hard",
    "irreversible": "impossible",
}
_DEFAULT_RECOVERY_TIMES: dict[str, int] = {
    "trivial": 5,
    "easy": 30,
    "hard": 240,
    "impossible": 1440,
}
MAX_SYSTEMS_IN_SUMMARY = 10


class BlastRadiusError(ValueError):
    """Raised when blast-radius inputs are invalid or a connector payload is malformed."""


class _PathRule(NamedTuple):
    prefix: str
    extract: Callable[[str], str | None]


def _extract_second_segment(path: str) -> str | None:
    parts = path.split("/")
    return parts[1] if len(parts) >= 2 and parts[1] else None


# Ordered list of path prefix rules — first matching prefix wins per path.
# Each rule maps a path prefix to the inferred system name or None (skip this path).
_PATH_INFERENCE_RULES: list[_PathRule] = [
    _PathRule("services/", _extract_second_segment),
    _PathRule("apps/", _extract_second_segment),
    _PathRule("infra/", lambda _: "infra"),
    _PathRule(".github/workflows/", lambda _: "ci"),
]


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class SoftwareBlastRadius(JsonSerializable):
    """Rich software-domain blast-radius estimate produced by calculate_software_blast_radius.

    This is a connector output consumed downstream by the decision engine.
    It is not a decision object itself.

    version validation: the constructor accepts any non-empty string to support migration scripts
    that must construct objects for multiple schema versions simultaneously. Strict version
    enforcement (must equal BLAST_RADIUS_VERSION) happens only during deserialization
    (from_dict / from_json) where schema compatibility actually matters.
    """

    scope: str
    affected_systems: list[str]
    affected_users: int | None  # None = unknown (never a claimed zero); 0 = trusted zero
    is_reversible: bool
    recovery_difficulty: str
    recovery_time_minutes: int
    human_summary: str
    version: str = field(default=BLAST_RADIUS_VERSION)
    calculation_source: str = field(default="heuristic")

    def __post_init__(self) -> None:  # pylint: disable=too-many-branches
        if self.scope not in _ALLOWED_SCOPES:
            allowed = ", ".join(sorted(_ALLOWED_SCOPES))
            raise BlastRadiusError(
                f"SoftwareBlastRadius.scope must be one of: {allowed}"
            )

        if not isinstance(self.affected_systems, list):
            raise BlastRadiusError("SoftwareBlastRadius.affected_systems must be a list")
        for i, item in enumerate(self.affected_systems):
            if not isinstance(item, str) or not item.strip():
                raise BlastRadiusError(
                    f"SoftwareBlastRadius.affected_systems[{i}] must be a non-empty string"
                )

        if self.affected_users is not None:
            validate_non_negative_int(
                "SoftwareBlastRadius.affected_users", self.affected_users, BlastRadiusError
            )

        if not isinstance(self.is_reversible, bool):
            raise BlastRadiusError("SoftwareBlastRadius.is_reversible must be a bool")

        if self.recovery_difficulty not in _ALLOWED_RECOVERY_DIFFICULTIES:
            allowed = ", ".join(sorted(_ALLOWED_RECOVERY_DIFFICULTIES))
            raise BlastRadiusError(
                f"SoftwareBlastRadius.recovery_difficulty must be one of: {allowed}"
            )

        validate_non_negative_int(
            "SoftwareBlastRadius.recovery_time_minutes",
            self.recovery_time_minutes,
            BlastRadiusError,
        )

        if not isinstance(self.human_summary, str) or not self.human_summary.strip():
            raise BlastRadiusError(
                "SoftwareBlastRadius.human_summary must be a non-empty string"
            )

        if not isinstance(self.version, str) or not self.version.strip():
            raise BlastRadiusError("SoftwareBlastRadius.version must be a non-empty string")

        if self.calculation_source not in _ALLOWED_CALCULATION_SOURCES:
            allowed = ", ".join(sorted(_ALLOWED_CALCULATION_SOURCES))
            raise BlastRadiusError(
                f"SoftwareBlastRadius.calculation_source must be one of: {allowed}"
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible dictionary representation."""
        return {
            "scope": self.scope,
            "affected_systems": list(self.affected_systems),
            "affected_users": self.affected_users,
            "is_reversible": self.is_reversible,
            "recovery_difficulty": self.recovery_difficulty,
            "recovery_time_minutes": self.recovery_time_minutes,
            "human_summary": self.human_summary,
            "version": self.version,
            "calculation_source": self.calculation_source,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SoftwareBlastRadius:
        """Construct a SoftwareBlastRadius from a plain dictionary.

        Raises BlastRadiusError if the version in data does not match BLAST_RADIUS_VERSION.
        This is stricter than the constructor because deserialization must guarantee
        schema compatibility — migrating old schemas requires an explicit upgrade path.
        """
        ensure_mapping("SoftwareBlastRadius", data, BlastRadiusError)
        if "version" in data and data["version"] != BLAST_RADIUS_VERSION:
            raise BlastRadiusError(
                f"Unsupported SoftwareBlastRadius version {data['version']!r}; "
                f"expected {BLAST_RADIUS_VERSION!r}"
            )
        require_keys(
            data,
            (
                "scope",
                "affected_systems",
                "affected_users",
                "is_reversible",
                "recovery_difficulty",
                "recovery_time_minutes",
                "human_summary",
            ),
            "SoftwareBlastRadius",
            BlastRadiusError,
        )
        reject_unknown_keys(
            data, _SOFTWARE_BLAST_RADIUS_FIELDS, "SoftwareBlastRadius", BlastRadiusError
        )
        return cls(
            scope=data["scope"],
            affected_systems=data["affected_systems"],
            affected_users=data["affected_users"],
            is_reversible=data["is_reversible"],
            recovery_difficulty=data["recovery_difficulty"],
            recovery_time_minutes=data["recovery_time_minutes"],
            human_summary=data["human_summary"],
            version=data.get("version", BLAST_RADIUS_VERSION),
            calculation_source=data.get("calculation_source", "heuristic"),
        )


# First-match path-inference loop; extraction would obscure the
# expand-never-narrow completeness rule documented below.
def _infer_affected_systems(  # pylint: disable=too-many-nested-blocks
    action: Action,
    observation: ConnectorObservation | None = None,
) -> list[str]:
    """Infer affected systems using the trust priority chain.

    Priority order (exclusive — first non-empty result wins):
      1. observation.services (trusted connector data) — if provided and non-empty
      2. observation.files_changed + observation.target_files path inference
         (trusted, structural)
      3. action.target_system fallback — only when no trusted file observations exist

    action.payload is NEVER read — neither services nor file paths. An agent can
    understate (or overstate) payload fields to manipulate blast radius scope; only
    connector-observed values are trusted.

    Completeness rule: when observation.files_changed_complete is False, the observed
    file list may be truncated, so path inference may EXPAND the affected set (add
    action.target_resource) but must never narrow it. Observed files that match no
    structural rule fall back to action.target_resource (the affected repository),
    not action.target_system (the provider).

    Output is sorted and deduplicated for deterministic results across runs.
    """
    if observation is not None and observation.services is not None:
        filtered = [s for s in observation.services if isinstance(s, str) and s.strip()]
        if filtered:
            return sorted(set(filtered))

    if observation is not None:
        obs_paths = list(observation.files_changed or ()) + list(observation.target_files or ())
        if obs_paths:
            inferred: set[str] = set()
            for path in obs_paths:
                for rule in _PATH_INFERENCE_RULES:
                    if path.startswith(rule.prefix):
                        result = rule.extract(path)
                        if result:
                            inferred.add(result)
                        break
            if inferred:
                # Incomplete file data may expand the blast radius but must never
                # narrow it: add the repository identifier (target_resource), not
                # the provider (target_system).
                if observation.files_changed_complete is False:
                    inferred.add(action.target_resource)
                return sorted(inferred)
            # Observed files exist but match no structural rule (e.g. only README.md):
            # the affected unit is the repository, not the provider.
            return [action.target_resource]

    return [action.target_system]


def _calculate_scope(
    action: Action,
    systems: list[str],
    observation: ConnectorObservation | None = None,
) -> str:
    """Classify scope using deterministic rules. First matching condition wins.

    critical flag comes ONLY from observation.critical — not from payload["critical"].
    """
    execution_scope = action.execution_scope
    critical_flag = observation is not None and observation.critical is True

    is_critical = (
        execution_scope == "global"
        or critical_flag
        or (
            "infra" in systems
            and execution_scope in {"production", "organization", "global"}
        )
    )
    if is_critical:
        return "critical"

    is_organization = execution_scope in {"organization", "production"} or len(systems) > 5
    if is_organization:
        return "organization"

    is_team = (2 <= len(systems) <= 5) or execution_scope == "repository"
    if is_team:
        return "team"

    return "local"


def _calculate_recovery_difficulty(
    is_reversible: bool, action_difficulty: str, scope: str
) -> str:
    """Map action reversibility to a recovery difficulty label.

    Precedence (applied in order):
      1. Map action_difficulty via _DIFFICULTY_MAP
      2. not is_reversible  → "impossible"  (hard override; local + irreversible stays impossible)
      3. local + reversible → "trivial"
    """
    difficulty = _DIFFICULTY_MAP.get(action_difficulty, "easy")

    if not is_reversible:
        return "impossible"

    if scope == "local":
        return "trivial"

    return difficulty


def _calculate_recovery_time(
    difficulty: str,
    observation: ConnectorObservation | None = None,
) -> int:
    """Return recovery time in minutes from observation or default heuristic estimates.

    recovery_time_minutes comes ONLY from observation — not from payload["recovery_time_minutes"].
    """
    if observation is not None and observation.recovery_time_minutes is not None:
        return observation.recovery_time_minutes
    return _DEFAULT_RECOVERY_TIMES[difficulty]


def _build_human_summary(  # pylint: disable=too-many-arguments
    systems: list[str],
    scope: str,
    users: int | None,
    difficulty: str,
    minutes: int,
    is_reversible: bool,
) -> str:
    """Build a deterministic human-readable summary.

    Systems list is bounded to MAX_SYSTEMS_IN_SUMMARY (10). When there are more than
    10 systems the excess is shown as '(+N more)' to keep summaries manageable for
    large monorepos.
    """
    n = len(systems)
    if n > MAX_SYSTEMS_IN_SUMMARY:
        displayed = ", ".join(systems[:MAX_SYSTEMS_IN_SUMMARY])
        extra = n - MAX_SYSTEMS_IN_SUMMARY
        csv = f"{displayed}, ... (+{extra} more)"
    else:
        csv = ", ".join(systems)

    users_text = "unknown" if users is None else str(users)
    summary = (
        f"This action affects {n} system(s): {csv}. "
        f"Scope is {scope}. "
        f"Estimated affected users: {users_text}. "
        f"Recovery is {difficulty} and expected to take {minutes} minutes."
    )
    if not is_reversible:
        summary += " Action is not reversible."
    return summary


def calculate_software_blast_radius(
    action: Action,
    observation: ConnectorObservation | None = None,
) -> SoftwareBlastRadius:  # pylint: disable=too-many-branches
    """Calculate a deterministic software blast-radius estimate for an action.

    Trust boundary: risk-relevant fields come ONLY from ConnectorObservation or
    action structural fields. action.payload is never read — payload values for
    services, files_changed, target_files, users_affected, critical, is_reversible,
    and recovery_time_minutes all have zero influence on the result.

    Raises BlastRadiusError if action is not an Action instance.
    """
    if not isinstance(action, Action):
        raise BlastRadiusError(
            f"action must be an Action instance, got {type(action).__name__!r}"
        )

    affected_systems = _infer_affected_systems(action, observation)

    # users_affected: from observation only; None when not observed — unknown is
    # never converted into a claimed zero. A trusted 0 from a connector remains 0.
    # payload["users_affected"] is NOT read.
    if observation is not None and observation.users_affected is not None:
        affected_users = observation.users_affected
    else:
        affected_users = None

    scope = _calculate_scope(action, affected_systems, observation)

    # is_reversible: from observation if provided; otherwise from action.reversibility.
    # payload["is_reversible"] is NOT read — an agent cannot claim an irreversible action
    # is reversible by placing is_reversible: true in payload.
    if observation is not None and observation.is_reversible is not None:
        is_reversible = observation.is_reversible
    else:
        is_reversible = action.reversibility.is_reversible

    recovery_difficulty = _calculate_recovery_difficulty(
        is_reversible, action.reversibility.difficulty, scope
    )
    recovery_time_minutes = _calculate_recovery_time(recovery_difficulty, observation)
    human_summary = _build_human_summary(
        affected_systems, scope, affected_users,
        recovery_difficulty, recovery_time_minutes, is_reversible,
    )

    return SoftwareBlastRadius(
        scope=scope,
        affected_systems=affected_systems,
        affected_users=affected_users,
        is_reversible=is_reversible,
        recovery_difficulty=recovery_difficulty,
        recovery_time_minutes=recovery_time_minutes,
        human_summary=human_summary,
        version=BLAST_RADIUS_VERSION,
        calculation_source="heuristic",
    )
