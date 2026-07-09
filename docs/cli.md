# CLI Reference

Voscus Core ships one command-line tool: `evaluate`, a local preview
evaluator that runs a caller-supplied `Action` through the exact same
canonical engine path as `POST /evaluate`.

> **`voscus evaluate` performs local preview evaluation of caller-supplied
> actions. It does not authenticate connector observations and always uses
> `facts_source=unverified_input`.**

---

## Invoking the command

This project is not currently packaged for installation (no `[project]` /
`[build-system]` table in `pyproject.toml`), so there is no literal `voscus`
executable yet. Invoke the module directly:

```bash
python -m voscus evaluate --action-json action.json
```

A real `voscus` console script would require adding standard Python
packaging to this repository — out of scope for this task, and not needed for
local use.

**Working directory note:** the default `--policy` path
(`policies/default.yaml`, used when neither `--policy` nor
`VOSCUS_POLICY_PATH` is set) is resolved **relative to the current working
directory**, not the repository root or the package location. Either run the
command from the repository root, or pass an explicit `--policy
path/to/policy.yaml`.

---

## `evaluate`

### Flags

| Flag | Required | Default | Meaning |
|---|---|---|---|
| `--action-json PATH` | yes | — | Path to a JSON file containing the Action to evaluate |
| `--policy PATH` | no | `$VOSCUS_POLICY_PATH` or `policies/default.yaml` | Policy YAML file to evaluate against |
| `--json` | no | off | Print the canonical result as JSON instead of a human-readable summary |
| `--verbose` / `-v` | no | off | Emit one metadata-only log line to stderr per run |

### Action JSON format

Two forms are accepted; the file is detected automatically:

**Bare form** (the canonical form — this is what `Action.from_dict()` expects
natively):

```json
{
  "agent_id": "agent-1",
  "action_type": "code_write",
  "execution_scope": "repository",
  "target_system": "github",
  "target_resource": "repo:org/project",
  "context": { "goal": "Update the README", "plan": null, "environment": "staging" },
  "permissions": { "roles": ["engineer"], "can_override": false, "requires_approval": false },
  "reversibility": { "is_reversible": true, "difficulty": "easy", "time_estimate": null },
  "payload": {}
}
```

**Wrapper form** — a root object with a single `"action"` key:

```json
{ "action": { "agent_id": "agent-1", "action_type": "code_write", "...": "..." } }
```

**Precedence:** if the parsed root object contains an `"action"` key, the
wrapper form is used, and the root **must contain only that key** — any
sibling field (`facts_source`, `policy_version`, `decision`, `risk_scores`,
`blast_radius`, `observation`, `triggered_rules`, `explanation`, or anything
else) causes the file to be rejected as invalid, exactly like `POST
/evaluate`'s strict top-level allowlist. If there is no `"action"` key, the
root object itself is treated as the bare Action dict — and
`Action.from_dict()`'s own schema strictness rejects any of those same
fields if they appear there instead, since none of them are valid Action
fields. Either way, the server/engine derives every evaluation field itself;
nothing from the file can become an authoritative result.

`id` and `timestamp` are optional in both forms and are auto-generated if
omitted.

### Example

```bash
python -m voscus evaluate --action-json action.json --policy policies/default.yaml
```

```text
Decision: ALLOW
Facts Source: unverified_input
Policy Version: 2026.05.19

Risk Scores:
  overall_risk: 0.00
  security_risk: 0.00
  operational_risk: 0.00
  compliance_risk: 0.00
  financial_risk: 0.00

Blast Radius:
  scope: team
  systems: github
  affected_users: unknown
  is_reversible: True
  recovery_difficulty: easy
  recovery_time_minutes: 30

Triggered Rules:
  - none

Explanation:
  Allowed because no blocking policy matched and overall risk is within threshold
```

(Captured from a real run against the shipped `policies/default.yaml` —
field values will differ for other actions/policies, but the shape is exact.) An action
with no triggered policy rules always prints `- none`; a nullable
`affected_users` always prints `unknown`, never a fabricated `0`. `Decision`
uses only the canonical vocabulary — `ALLOW`, `WARN`, `ESCALATE`, `BLOCK` —
never the legacy `REQUIRE_APPROVAL`.

### `--json` mode

```bash
python -m voscus evaluate --action-json action.json --json
```

Prints `json.dumps(result.to_dict(), indent=2, sort_keys=True)` verbatim —
the exact canonical `EvaluationResult` shape, identical to `POST /evaluate`'s
response body (minus `request_id`, which is an HTTP-only concept). Includes
`"facts_source": "unverified_input"` and a nullable
`"blast_radius": {"affected_users": null}` when user impact is unknown.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Evaluation completed — **any** decision, including `ESCALATE`/`BLOCK`, is still a successful run |
| `1` | Policy could not be loaded, a known engine-domain failure occurred, or an unexpected internal error occurred (sanitized) |
| `2` | CLI usage or input error: missing `--action-json`, file missing/unreadable, invalid UTF-8, malformed JSON, non-object JSON, invalid Action schema |

A nonzero exit code is never returned solely because the decision was not
`ALLOW`.

### Trust model

```python
result = evaluate_action(
    action=action,
    policy_set=policy_set,
    observation=None,
    facts_source=UNVERIFIED_INPUT,
)
```

`observation` is always `None` — the CLI never constructs a
`ConnectorObservation` from the input file, and `facts_source` is always
`"unverified_input"`, never `"connector_observed"`. This is not merely a
label on the output: the normalized `Action` itself remains low-trust input
and still hits real structural safeguards (e.g. the `data_mutate` /
`permission_grant` action-type escalation floor) and policy evaluation — a
crafted input file cannot use this command to produce an authoritative,
connector-observed result. Authenticated GitHub webhook evaluation goes
through `voscus.connectors.github.GitHubConnector.evaluate_verified`, not
this CLI.

### No persistence

`voscus evaluate` never writes to the database — no row is created in
`actions`, `decisions`, `escalations`, or `audit_log`. For a durable, audited
record, use `POST /decisions` instead.

### Errors and sanitization

Policy-loading and engine-domain failures never print `str(exc)` — the CLI
always prints a fixed, generic message
(`error: policy could not be loaded` / `error: action could not be
evaluated`) regardless of what the underlying exception says. The one
exception is the file-not-found message (`error: cannot read action JSON
file: <path>`), which echoes the path the operator themselves passed as a CLI
argument — that's normal CLI behavior, not a redaction concern, since it's
never remote/attacker-controlled content.

Unexpected exceptions (anything outside the known engine-domain exception
set) are also sanitized to exit code `1` — there is no project-wide debug
flag that exposes raw tracebacks.

### Logging (`--verbose`)

Without `--verbose`, the command prints only its normal stdout/stderr output
— no additional logging. With `--verbose`, one structured metadata-only line
is emitted to stderr:

- On success: `action_id`, `action_type`, `decision`, `policy_version`,
  `facts_source`.
- On failure: `exception_type` only — never the exception message.

**Never logged, at any verbosity:** the full action JSON, the action
payload, tokens, credentials, or raw exception text that might contain
user-controlled values.
