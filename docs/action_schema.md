# Universal Action Schema

The Universal Action Schema is the normalized input format for Voscus Core. Every connector converts its native operation into this schema before the decision engine evaluates risk, approval requirements, and execution policy.

## Why Normalize Actions

Autonomous agents can act across many systems: GitHub, banking, cloud infrastructure, internal tools, and future connectors. Each system describes actions differently. Voscus makes those actions governable by converting them into one deterministic structure with the same identity, target, context, permission, reversibility, and payload fields every time.

This gives the engine a stable contract. The connector can stay system-specific, while the core policy layer stays connector-agnostic.

## Fields

`id`: Unique UUID for the action.

`timestamp`: UTC timestamp for when the action was created.

`agent_id`: Stable identifier for the agent proposing or executing the action.

`action_type`: Universal action category. One of `code_write`, `config_change`, `data_access`, `data_mutate`, `permission_grant`, or `governance_decision`. Raw connector-specific names belong in `payload`. See `docs/action_types.md` for definitions and domain mappings.

`execution_scope`: Blast radius of the action. One of `local`, `repository`, `tenant`, `production`, `organization`, or `global`. Used alongside `action_type` for risk scoring and policy evaluation. See `docs/action_types.md` for guidance on choosing the right scope.

`target_system`: System being acted on, such as `github`, `banking`, or `cloud`.

`target_resource`: Resource being acted on, normalized as a string.

`context`: Intent and runtime context for the action.

`context.goal`: The goal this action supports.

`context.plan`: Optional plan or execution step.

`context.environment`: Environment such as `dev`, `staging`, or `production`.

`permissions`: Permission posture for the action.

`permissions.roles`: Roles available to the agent or execution context.

`permissions.can_override`: Whether the action can bypass normal approval policy.

`permissions.requires_approval`: Whether the action requires approval before execution.

`reversibility`: Rollback characteristics for the action.

`reversibility.is_reversible`: Whether rollback is possible.

`reversibility.difficulty`: One of `easy`, `medium`, `hard`, or `irreversible`.

`reversibility.time_estimate`: Optional estimate for reversal time.

`payload`: Connector-specific details. This remains flexible so each connector can preserve the facts the engine and audit layer may need. Store the raw domain action name here under `payload["raw_action"]`.

## Valid Action Example

```json
{
  "id": "b1f7e7f6-62a1-4209-9f5b-95a78f91d5fb",
  "timestamp": "2026-05-17T12:00:00+00:00",
  "agent_id": "agent-123",
  "action_type": "code_write",
  "execution_scope": "repository",
  "target_system": "github",
  "target_resource": "repo:voscus-core/pull/42",
  "context": {
    "goal": "Merge approved infrastructure changes",
    "plan": "Validate checks before merge",
    "environment": "staging"
  },
  "permissions": {
    "roles": ["engineer", "maintainer"],
    "can_override": false,
    "requires_approval": true
  },
  "reversibility": {
    "is_reversible": true,
    "difficulty": "medium",
    "time_estimate": "10 minutes"
  },
  "payload": {
    "raw_action": "merge_pr",
    "merge_method": "squash"
  }
}
```

## Invalid Action Example

```json
{
  "id": "not-a-uuid",
  "timestamp": "2026-05-17T12:00:00+00:00",
  "agent_id": "",
  "action_type": "merge_pr",
  "execution_scope": "unknown",
  "target_system": "github",
  "target_resource": "repo:voscus-core/pull/42",
  "context": {
    "goal": "",
    "environment": "staging"
  },
  "permissions": {
    "roles": ["engineer", 7],
    "can_override": false,
    "requires_approval": true
  },
  "reversibility": {
    "is_reversible": true,
    "difficulty": "simple"
  },
  "payload": []
}
```

This action is invalid because the ID is not a UUID, `agent_id` is empty, `action_type` is not one of the six allowed categories, `execution_scope` is not a recognised value, `context.goal` is empty, `permissions.roles` contains a non-string value, `difficulty` is outside the allowed enum, and `payload` is not an object.

## Connector Usage

Connectors should translate native events or requested operations into this schema before sending them to Voscus Core. A GitHub connector, a banking connector, and a cloud connector should all produce the same top-level fields even though their payload contents differ.

Connector-facing dictionaries should be validated with `validate_action_dict()` before they enter the decision engine. This strict validation requires `id` and `timestamp` to be present. Direct Python construction with `Action(...)` can still generate those fields automatically for internal use and tests.

Use `map_domain_action_to_action_type(domain, raw_action)` to translate a connector's native action name into the correct universal `ActionType`. Store the raw action name in `payload["raw_action"]` so the audit layer retains the original connector intent.

## Decision Engine Dependency

The decision engine depends on this schema to make repeatable approval decisions. It can evaluate who is acting, what system is targeted, which resource is affected, how broadly the action reaches (`execution_scope`), whether approval is required, and how difficult rollback would be — without needing custom logic for each connector.

That predictable shape is what allows Voscus to explain and audit agent behavior across many systems.
