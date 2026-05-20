"""Connector-specific raw action names mapped to universal ActionType values."""

from __future__ import annotations

from src.voscus.engine.types import ActionType, ActionValidationError

_DOMAIN_ACTION_MAP: dict[str, dict[str, ActionType]] = {
    "github": {
        "create_pr": ActionType.CODE_WRITE,
        "merge_pr": ActionType.CODE_WRITE,
        "modify_workflow": ActionType.CONFIG_CHANGE,
        "change_branch_protection": ActionType.PERMISSION_GRANT,
    },
    "banking": {
        "view_customer_record": ActionType.DATA_ACCESS,
        "update_customer_record": ActionType.DATA_MUTATE,
        "approve_loan": ActionType.GOVERNANCE_DECISION,
        "reject_loan": ActionType.GOVERNANCE_DECISION,
    },
    "cloud": {
        "read_s3_bucket": ActionType.DATA_ACCESS,
        "delete_s3_object": ActionType.DATA_MUTATE,
        "change_iam_policy": ActionType.PERMISSION_GRANT,
        "update_security_group": ActionType.CONFIG_CHANGE,
    },
}


def map_domain_action_to_action_type(domain: str, raw_action: str) -> ActionType:
    """Map a connector-specific raw action name to a universal ActionType."""
    domain_map = _DOMAIN_ACTION_MAP.get(domain.lower())
    if domain_map is None:
        raise ActionValidationError(f"Unknown domain: {domain!r}")
    action_type = domain_map.get(raw_action.lower())
    if action_type is None:
        raise ActionValidationError(
            f"Unknown action {raw_action!r} for domain {domain!r}"
        )
    return action_type
