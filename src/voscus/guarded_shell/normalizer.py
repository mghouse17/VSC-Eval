"""Assessment → canonical Action + ConnectorObservation (D1/D2).

The guarded shell layer is a trusted observer: it owns both the engine
``Action.payload`` (``requested`` vs ``observed`` sub-maps) and the
``ConnectorObservation``. ``action_type`` is chosen from observed risk (no engine
change). Secret values never enter the payload or the observation.
"""

from __future__ import annotations

from voscus.engine.action_schema import (
    Action,
    ActionContext,
    ActionPermissions,
    ActionReversibility,
)
from voscus.engine.connector_observation import ConnectorObservation
from voscus.observers import ObserverLimits, TrustedObserverService
from voscus.guarded_shell.models import ShellPreflightAssessment

__all__ = ["build_action_and_observation"]

_CONNECTOR_SOURCE = "shell"


def _observed_payload(assessment: ShellPreflightAssessment) -> dict[str, object]:
    exe = assessment.executable
    protected_voscus = any(f.protected_voscus for f in assessment.declared_path_facts)
    return {
        "resolved_executable": exe.resolved_path,
        "executable_trusted": exe.trusted,
        "hash_status": exe.hash_status,
        "interpreter_mode": assessment.interpreter_mode.value,
        "interpreter_script": assessment.interpreter_mode.value in ("script_file", "module"),
        "category": assessment.category,
        "network_required": assessment.network.required,
        "filesystem_mutation": assessment.filesystem_mutation,
        "sensitive": assessment.sensitive,
        "git_sensitive": assessment.git_sensitive,
        "working_dir_git_tracked": assessment.working_dir_git_tracked,
        "protected_voscus": protected_voscus,
        "destructive": assessment.destructive,
        "secrets_present": assessment.secrets_present,
    }


def build_action_and_observation(
    assessment: ShellPreflightAssessment,
) -> tuple[Action, ConnectorObservation]:
    """Build the canonical (Action, ConnectorObservation) for the engine."""
    request = assessment.request
    exe = assessment.executable
    resource = exe.workspace_relative or (
        exe.resolved_path.rsplit("/", 1)[-1] if exe.resolved_path else request.executable
    )
    is_reversible = assessment.action_type == "data_access"

    payload = {
        "event_source": _CONNECTOR_SOURCE,
        # See guarded_files.normalizer: the digests make the canonical action a
        # complete, comparable description of the request and the state it was
        # assessed against, so a resumed operation cannot be substituted for the
        # one that was approved (audit Gate 1 item 2).
        "request_fingerprint": assessment.request_fingerprint,
        "assessment_fingerprint": assessment.assessment_fingerprint,
        "requested": {
            "operation": "execute",
            "executable": request.executable,
            "redacted_argv": list(assessment.arguments.redacted_argv),
            "working_directory": request.working_directory,
            "network_required": request.declared_network.required,
            "declared_path_count": len(request.declared_paths),
        },
        "observed": _observed_payload(assessment),
    }

    action = Action(
        agent_id=assessment.actor.actor_id,
        action_type=assessment.action_type,
        execution_scope=assessment.execution_scope,
        target_system=_CONNECTOR_SOURCE,
        target_resource=resource,
        context=ActionContext(
            goal=f"execute {resource}", plan=None, environment="local"
        ),
        permissions=ActionPermissions(
            roles=(), can_override=False, requires_approval=False
        ),
        reversibility=ActionReversibility(
            is_reversible=is_reversible,
            difficulty="easy" if is_reversible else "hard",
            time_estimate=None,
        ),
        payload=payload,
    )

    target_files = tuple(
        f.workspace_relative for f in assessment.declared_path_facts
        if f.workspace_relative
    )
    observation_kwargs: dict = {
        "source": _CONNECTOR_SOURCE,
        "is_reversible": is_reversible,
        "environment": "local",
        "secrets_detected": True if assessment.secrets_present else None,
        "target_files": target_files or None,
        "critical": True if assessment.git_sensitive else None,
    }
    # Trusted observation: derive force-push / history-rewrite / permission facts
    # from the parsed canonical command (never re-splitting raw shell text).
    declared = [f.workspace_relative for f in assessment.declared_path_facts
                if f.workspace_relative]
    findings = TrustedObserverService(ObserverLimits.from_config()).inspect_shell_command(
        executable=exe.resolved_path or request.executable,
        argv=request.arguments, declared_paths=declared,
    )
    payload["observed"].update(findings.to_observed_payload())
    if findings.observation_kwargs().get("permission_escalation"):
        observation_kwargs["permission_escalation"] = True
    observation = ConnectorObservation(**observation_kwargs)
    return action, observation
