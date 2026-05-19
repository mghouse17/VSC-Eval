"""Live Action examples — one per ActionType, with a realistic ExecutionScope."""

from voscus.engine.action_schema import (
    Action,
    ActionContext,
    ActionPermissions,
    ActionReversibility,
    ActionType,
    ExecutionScope,
)

# code_write — GitHub PR creation
# A developer agent opens a pull request against a single repository.
code_write_example = Action(
    agent_id="github-agent-001",
    action_type=ActionType.CODE_WRITE,
    execution_scope=ExecutionScope.REPOSITORY,
    target_system="github",
    target_resource="repo:voscus-core/pull/101",
    context=ActionContext(
        goal="Add execution_scope field to universal action schema",
        plan="Open PR for review; merge after CI passes",
        environment="staging",
    ),
    permissions=ActionPermissions(
        roles=["engineer"],
        can_override=False,
        requires_approval=True,
    ),
    reversibility=ActionReversibility(
        is_reversible=True,
        difficulty="easy",
        time_estimate="5 minutes",
    ),
    payload={
        "raw_action": "create_pr",
        "branch": "feat/execution-scope",
        "base": "main",
        "draft": False,
    },
)

# config_change — cloud security group update
# An infrastructure agent tightens inbound rules on a production security group.
config_change_example = Action(
    agent_id="cloud-agent-002",
    action_type=ActionType.CONFIG_CHANGE,
    execution_scope=ExecutionScope.PRODUCTION,
    target_system="cloud",
    target_resource="aws:security-group:sg-0a1b2c3d4e",
    context=ActionContext(
        goal="Restrict SSH access to VPN CIDR block only",
        plan="Remove 0.0.0.0/0 ingress rule and apply restricted rule",
        environment="production",
    ),
    permissions=ActionPermissions(
        roles=["infra-engineer", "security-reviewer"],
        can_override=False,
        requires_approval=True,
    ),
    reversibility=ActionReversibility(
        is_reversible=True,
        difficulty="medium",
        time_estimate="15 minutes",
    ),
    payload={
        "raw_action": "update_security_group",
        "rule_change": "restrict_ssh",
        "previous_cidr": "0.0.0.0/0",
        "new_cidr": "10.0.0.0/8",
    },
)

# data_access — customer record read
# A banking agent reads a customer profile for a loan eligibility check.
data_access_example = Action(
    agent_id="banking-agent-003",
    action_type=ActionType.DATA_ACCESS,
    execution_scope=ExecutionScope.TENANT,
    target_system="banking",
    target_resource="customer:cust-00842",
    context=ActionContext(
        goal="Retrieve customer profile for loan eligibility check",
        plan=None,
        environment="production",
    ),
    permissions=ActionPermissions(
        roles=["loan-officer"],
        can_override=False,
        requires_approval=False,
    ),
    reversibility=ActionReversibility(
        is_reversible=True,
        difficulty="easy",
        time_estimate=None,
    ),
    payload={
        "raw_action": "view_customer_record",
        "fields_requested": ["credit_score", "income", "existing_loans"],
    },
)

# data_mutate — database record update
# A banking agent updates a customer address after identity verification.
data_mutate_example = Action(
    agent_id="banking-agent-004",
    action_type=ActionType.DATA_MUTATE,
    execution_scope=ExecutionScope.TENANT,
    target_system="banking",
    target_resource="customer:cust-00842/address",
    context=ActionContext(
        goal="Update verified mailing address following identity check",
        plan="Write new address; retain previous address in audit log",
        environment="production",
    ),
    permissions=ActionPermissions(
        roles=["customer-service"],
        can_override=False,
        requires_approval=False,
    ),
    reversibility=ActionReversibility(
        is_reversible=True,
        difficulty="easy",
        time_estimate="1 minute",
    ),
    payload={
        "raw_action": "update_customer_record",
        "field": "mailing_address",
        "new_value": "42 Redwood Lane, San Francisco, CA 94102",
    },
)

# permission_grant — IAM role change
# A cloud agent attaches an admin policy to a service account across the org.
permission_grant_example = Action(
    agent_id="cloud-agent-005",
    action_type=ActionType.PERMISSION_GRANT,
    execution_scope=ExecutionScope.ORGANIZATION,
    target_system="cloud",
    target_resource="aws:iam:role/voscus-deploy",
    context=ActionContext(
        goal="Grant deployment role AdministratorAccess for initial infrastructure bootstrap",
        plan="Attach policy; schedule automated revocation after 24 hours",
        environment="production",
    ),
    permissions=ActionPermissions(
        roles=["security-engineer", "platform-lead"],
        can_override=False,
        requires_approval=True,
    ),
    reversibility=ActionReversibility(
        is_reversible=True,
        difficulty="easy",
        time_estimate="2 minutes",
    ),
    payload={
        "raw_action": "change_iam_policy",
        "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
        "operation": "attach",
        "auto_revoke_hours": 24,
    },
)

# governance_decision — loan approval
# A banking agent records a human-approved decision on a pending loan application.
governance_decision_example = Action(
    agent_id="banking-agent-006",
    action_type=ActionType.GOVERNANCE_DECISION,
    execution_scope=ExecutionScope.TENANT,
    target_system="banking",
    target_resource="loan-application:app-20260517-001",
    context=ActionContext(
        goal="Approve home loan application after underwriter review",
        plan="Record decision and trigger disbursement workflow",
        environment="production",
    ),
    permissions=ActionPermissions(
        roles=["underwriter", "loan-officer"],
        can_override=False,
        requires_approval=True,
    ),
    reversibility=ActionReversibility(
        is_reversible=False,
        difficulty="irreversible",
        time_estimate=None,
    ),
    payload={
        "raw_action": "approve_loan",
        "loan_id": "app-20260517-001",
        "amount_usd": 450000,
        "term_years": 30,
        "decision": "approved",
    },
)

ALL_EXAMPLES = [
    code_write_example,
    config_change_example,
    data_access_example,
    data_mutate_example,
    permission_grant_example,
    governance_decision_example,
]
