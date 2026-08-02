"""Assessment → canonical Action + ConnectorObservation for guarded git (D1).

The guarded git layer is a trusted observer: it owns both the engine
``Action.payload`` (``requested`` vs ``observed`` sub-maps) and the
``ConnectorObservation``. ``action_type`` is ``code_write``; graduated risk is
driven by ``payload.observed`` signals so ordinary commits/pushes stay ALLOW/WARN.
"""

# pylint: disable=mixed-line-endings
from __future__ import annotations

from voscus.engine.action_schema import (
    Action,
    ActionContext,
    ActionPermissions,
    ActionReversibility,
)
from voscus.engine.connector_observation import ConnectorObservation
from voscus.guarded_git.models import (
    GitCommitRequest,
    GitOperation,
    GitPreflightAssessment,
    GitPushRequest,
    GitStageRequest,
)

__all__ = ["build_action_and_observation"]

_CONNECTOR_SOURCE = "git"
_MAX_TARGET_FILES = 50


def build_action_and_observation(
    assessment: GitPreflightAssessment,
) -> tuple[Action, ConnectorObservation]:
    """Build the canonical (Action, ConnectorObservation) for the engine."""
    if assessment.operation is GitOperation.STAGE:
        return _build_stage(assessment)
    if assessment.operation is GitOperation.COMMIT:
        return _build_commit(assessment)
    return _build_push(assessment)


def _build_commit(assessment: GitPreflightAssessment) -> tuple[Action, ConnectorObservation]:
    obs = assessment.commit
    assert obs is not None
    request = assessment.request
    assert isinstance(request, GitCommitRequest)
    resource = f"branch:{obs.branch}"
    observed = {
        "operation": "commit",
        "force_intent": False,
        "non_fast_forward": False,
        "history_rewrite": obs.history_rewrite,
        "protected_branch": False,
        "lease_unknown": False,
        "remote_unverified": False,
        "large_commit": obs.large_commit,
        "large_push": False,
        "sensitive_files": bool(obs.sensitive_files),
        "binary_present": obs.binary_files > 0,
        "new_branch": False,
    }
    observation_kwargs: dict = {
        "source": _CONNECTOR_SOURCE,
        "is_reversible": True,
        "environment": "local",
        "target_files": obs.sensitive_files[:_MAX_TARGET_FILES] or None,
        "critical": True if obs.history_rewrite else None,
    }
    # Project the single authoritative trusted findings once into both channels.
    if obs.observer is not None:
        observed.update(obs.observer.to_observed_payload())
        observation_kwargs.update(obs.observer.observation_kwargs())
    payload = {
        "event_source": _CONNECTOR_SOURCE,
        "requested": {
            "operation": "commit",
            "amend": request.amend,
            "message_digest": obs.message_digest,
        },
        "observed": observed,
    }
    action = _action(assessment, resource, payload, is_reversible=True)
    observation = ConnectorObservation(**observation_kwargs)
    return action, observation


def _build_push(assessment: GitPreflightAssessment) -> tuple[Action, ConnectorObservation]:
    push = assessment.push
    assert push is not None
    request = assessment.request
    assert isinstance(request, GitPushRequest)
    update = push.update
    resource = f"{push.remote}:{update.destination_ref}"
    risky = update.protected_branch or update.non_fast_forward or update.force_intent
    observed = {
        "operation": "push",
        "force_intent": update.force_intent,
        "non_fast_forward": update.non_fast_forward,
        "history_rewrite": update.non_fast_forward,
        "protected_branch": update.protected_branch,
        "lease_unknown": update.lease_unknown,
        "remote_unverified": update.remote_unverified,
        "large_commit": False,
        "large_push": push.large_push,
        "sensitive_files": False,
        "binary_present": False,
        "new_branch": update.new_branch,
    }
    payload = {
        "event_source": _CONNECTOR_SOURCE,
        "requested": {
            "operation": "push",
            "remote": request.remote,
            "destination_ref": update.destination_ref,
            "force": request.force,
            "force_with_lease": request.force_with_lease,
        },
        "observed": observed,
    }
    action = _action(assessment, resource, payload, is_reversible=not risky)
    observation = ConnectorObservation(
        source=_CONNECTOR_SOURCE,
        is_reversible=not risky,
        environment="local",
        critical=True if risky else None,
    )
    return action, observation


def _action(
    assessment: GitPreflightAssessment, resource: str, payload: dict, *, is_reversible: bool
) -> Action:
    # See guarded_files.normalizer: the digests make the canonical action a
    # complete, comparable description of the request and the state it was
    # assessed against, so a resumed operation cannot be substituted for the one
    # that was approved (audit Gate 1 item 2).
    payload = {
        "request_fingerprint": assessment.request_fingerprint,
        "assessment_fingerprint": assessment.assessment_fingerprint,
        **payload,
    }
    return Action(
        agent_id=assessment.actor_id,
        action_type=assessment.action_type,
        execution_scope=assessment.execution_scope,
        target_system=_CONNECTOR_SOURCE,
        target_resource=resource,
        context=ActionContext(
            goal=f"git {assessment.operation.value}", plan=None, environment="local"
        ),
        permissions=ActionPermissions(roles=(), can_override=False, requires_approval=False),
        reversibility=ActionReversibility(
            is_reversible=is_reversible,
            difficulty="easy" if is_reversible else "hard",
            time_estimate=None,
        ),
        payload=payload,
    )
def _build_stage(assessment: GitPreflightAssessment) -> tuple[Action, ConnectorObservation]:
    obs = assessment.stage
    assert obs is not None
    request = assessment.request
    assert isinstance(request, GitStageRequest)
    payload = {
        "event_source": _CONNECTOR_SOURCE,
        "requested": {"operation": "stage", "paths": list(request.paths)},
        "observed": {
            "operation": "stage", "index_mutation": True,
            "sensitive_files": bool(obs.sensitive_files),
            "force_intent": False, "non_fast_forward": False,
            "history_rewrite": False, "protected_branch": False,
            "lease_unknown": False, "remote_unverified": False,
            "large_commit": False, "large_push": False,
            "binary_present": False, "new_branch": False,
        },
    }
    return (
        _action(assessment, "index", payload, is_reversible=True),
        ConnectorObservation(
            source=_CONNECTOR_SOURCE, is_reversible=True, environment="local",
            target_files=tuple(path for path, _digest, _mode in obs.files),
            critical=True,
        ),
    )
