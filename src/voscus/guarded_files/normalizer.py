"""Assessment → canonical Action + ConnectorObservation (D1, D2, R2, R18).

The guarded filesystem layer is a trusted observer, so it owns both the engine
``Action.payload`` and the ``ConnectorObservation``. Two things are kept strictly
separate:

* ``payload.requested`` — untrusted caller intent (operation, flags).
* ``payload.observed`` — independently-derived facts; only these enter the
  trusted ``ConnectorObservation``.

``action_type`` is selected from observed destructiveness (never agent claims),
mirroring the GitHub normalizer, so non-destructive operations avoid the
unconditional ``data_mutate`` ESCALATE floor while destructive / tracked /
sensitive / git-unknown mutations inherit it.
"""

from __future__ import annotations

from voscus.engine.action_schema import (
    Action,
    ActionContext,
    ActionPermissions,
    ActionReversibility,
)
from voscus.engine.connector_observation import ConnectorObservation
from voscus.engine.types import ReversibilityDifficulty
from voscus.observers import ObserverLimits, TrustedObserverService
from voscus.guarded_files.models import (
    FilesystemOperation,
    FilesystemPreflightAssessment,
    GitPathStatus,
    PathAssessment,
    ReversibilityClass,
    SensitivityAssessment,
)

__all__ = [
    "derive_destructive",
    "derive_git_sensitive_mutation",
    "derive_action_type",
    "derive_execution_scope",
    "build_action_and_observation",
]

_CONNECTOR_SOURCE = "filesystem"


def _overwrites(destination: PathAssessment | None) -> bool:
    return destination is not None and destination.exists


def derive_git_sensitive_mutation(
    source_git: GitPathStatus, destination_git: GitPathStatus | None
) -> bool:
    """True when the mutation touches tracked/unknown git state (R17)."""
    if source_git.tracked or source_git.status_unknown:
        return True
    if source_git.tracked_descendant_count > 0:
        return True
    if destination_git is not None and (
        destination_git.tracked or destination_git.status_unknown
    ):
        return True
    return False


def derive_destructive(
    operation: FilesystemOperation,
    source: PathAssessment,
    destination: PathAssessment | None,
    source_sensitivity: SensitivityAssessment,
    git_sensitive_mutation: bool,
) -> bool:
    """Whether the operation is destructive / high-risk (drives action_type)."""
    if operation in (FilesystemOperation.READ, FilesystemOperation.MKDIR):
        return False
    if operation is FilesystemOperation.DELETE:
        return True
    if operation is FilesystemOperation.WRITE:
        return (
            source.exists  # overwrite
            or source_sensitivity.sensitive
            or git_sensitive_mutation
        )
    # rename / move
    return (
        _overwrites(destination)
        or source_sensitivity.sensitive
        or git_sensitive_mutation
    )


def derive_action_type(
    operation: FilesystemOperation, destructive: bool
) -> str:
    """Select the engine ActionType string from observed destructiveness (R1/R18)."""
    if operation is FilesystemOperation.READ:
        return "data_access"
    if operation is FilesystemOperation.MKDIR:
        return "code_write"
    if operation is FilesystemOperation.WRITE:
        return "data_mutate" if destructive else "code_write"
    if operation is FilesystemOperation.DELETE:
        return "data_mutate"
    # rename / move
    return "data_mutate" if destructive else "code_write"


def derive_execution_scope(source_git: GitPathStatus) -> str:
    """Repository scope inside a git repo (or unknown), else local."""
    if source_git.repository_detected or source_git.status_unknown:
        return "repository"
    return "local"


def _reversibility_difficulty(assessment: FilesystemPreflightAssessment) -> str:
    mapping = {
        ReversibilityClass.FULLY_REVERSIBLE: ReversibilityDifficulty.EASY,
        ReversibilityClass.REVERSIBLE_WITH_BACKUP: ReversibilityDifficulty.MEDIUM,
        ReversibilityClass.PARTIALLY_REVERSIBLE: ReversibilityDifficulty.HARD,
        ReversibilityClass.IRREVERSIBLE: ReversibilityDifficulty.IRREVERSIBLE,
        ReversibilityClass.UNKNOWN: ReversibilityDifficulty.HARD,
    }
    return mapping[assessment.reversibility.classification].value


def _observed_payload(assessment: FilesystemPreflightAssessment) -> dict[str, object]:
    src = assessment.source
    dst = assessment.destination
    src_git = assessment.source_git
    dst_git = assessment.destination_git
    protected_voscus = (
        assessment.source_sensitivity.category is not None
        and assessment.source_sensitivity.category.value
        in ("voscus_state", "version_control")
    )
    return {
        "resolved_source": src.resolved_target,
        "resolved_destination": dst.resolved_target if dst else None,
        "workspace_relative": src.workspace_relative,
        "source_exists": src.exists,
        "source_type": src.object_type.value,
        "destination_exists": dst.exists if dst else None,
        "destination_type": dst.object_type.value if dst else None,
        "source_git_tracked": src_git.tracked,
        "source_git_modified": src_git.modified,
        "source_git_staged": src_git.staged,
        "source_git_ignored": src_git.ignored,
        "source_git_status_unknown": src_git.status_unknown,
        "destination_git_tracked": dst_git.tracked if dst_git else None,
        "destination_git_modified": dst_git.modified if dst_git else None,
        "destination_git_status_unknown": (
            dst_git.status_unknown if dst_git else None
        ),
        "tracked_descendant_count": src_git.tracked_descendant_count,
        "git_tracked": src_git.tracked,
        "git_sensitive_mutation": assessment.git_sensitive_mutation,
        "sensitive": assessment.source_sensitivity.sensitive,
        "sensitive_category": (
            assessment.source_sensitivity.category.value
            if assessment.source_sensitivity.category
            else None
        ),
        "protected_voscus": protected_voscus,
        "affected_entries": assessment.impact.total_entry_count,
        "total_entry_count": assessment.impact.total_entry_count,
        "multiple_entries": assessment.impact.multiple_entries,
        "impact_truncated": assessment.impact.traversal_truncated,
        "reversibility": assessment.reversibility.classification.value,
        "destructive": assessment.destructive,
    }


def build_action_and_observation(
    assessment: FilesystemPreflightAssessment,
) -> tuple[Action, ConnectorObservation]:
    """Build the canonical (Action, ConnectorObservation) for the engine."""
    request = assessment.request
    src = assessment.source
    resource = src.workspace_relative or src.requested_path

    requested_payload = {
        "operation": request.operation.value,
        "overwrite": request.overwrite,
        "recursive": request.recursive,
        "create_parents": request.create_parents,
        "directories_to_create": list(assessment.impact.directories_to_create),
    }
    payload = {
        "event_source": _CONNECTOR_SOURCE,
        # The two digests make the canonical action a COMPLETE description of
        # what was requested and what was observed. Without them two actions
        # that differ only in write content — or in the state they were assessed
        # against — serialize identically, and a resumed operation could be
        # substituted for the one that was approved (audit Gate 1 item 2). No
        # policy rule addresses them; they exist to be compared.
        "request_fingerprint": assessment.request_fingerprint,
        "assessment_fingerprint": assessment.assessment_fingerprint,
        # Policy rules address these via nested dot-paths, e.g.
        # payload.observed.git_tracked / payload.requested.overwrite.
        "requested": requested_payload,
        "observed": _observed_payload(assessment),
    }

    is_reversible = assessment.reversibility.classification in (
        ReversibilityClass.FULLY_REVERSIBLE,
        ReversibilityClass.REVERSIBLE_WITH_BACKUP,
    )
    action = Action(
        agent_id=assessment.actor.actor_id,
        action_type=assessment.action_type,
        execution_scope=assessment.execution_scope,
        target_system=_CONNECTOR_SOURCE,
        target_resource=resource,
        context=ActionContext(
            goal=f"{request.operation.value} {resource}",
            plan=None,
            environment="local",
        ),
        permissions=ActionPermissions(
            roles=(), can_override=False, requires_approval=False
        ),
        reversibility=ActionReversibility(
            is_reversible=is_reversible,
            difficulty=_reversibility_difficulty(assessment),
            time_estimate=None,
        ),
        payload=payload,
    )

    target_files = (
        (src.workspace_relative,) if src.workspace_relative else None
    )
    observation_kwargs: dict = {
        "source": _CONNECTOR_SOURCE,
        "is_reversible": is_reversible,
        "environment": "local",
        # Secret-implying sensitivity maps to the engine security floor.
        "secrets_detected": True if assessment.source_sensitivity.is_secret else None,
        "target_files": target_files,
        "files_changed_complete": not assessment.impact.traversal_truncated,
        "critical": (
            True if (assessment.source_git.tracked_descendant_count > 0) else None
        ),
    }
    # Trusted content observation: scan the exact bytes a write would persist.
    if request.operation is FilesystemOperation.WRITE and request.content is not None:
        findings = TrustedObserverService(
            ObserverLimits.from_config()
        ).inspect_file_write(path=resource, content=request.content)
        payload["observed"].update(findings.to_observed_payload())
        projected = findings.observation_kwargs()
        if projected.get("secrets_detected"):
            observation_kwargs["secrets_detected"] = True
        if projected.get("critical"):
            observation_kwargs["critical"] = True
        observation_kwargs["files_changed_complete"] = (
            observation_kwargs["files_changed_complete"] and not findings.scan_truncated
        )
    observation = ConnectorObservation(**observation_kwargs)
    return action, observation
