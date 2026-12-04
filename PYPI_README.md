# voscus-cli

**Runtime trust infrastructure for autonomous agents.** Voscus evaluates what an
AI agent is about to do *before* it happens and decides **ALLOW / WARN /
ESCALATE / BLOCK** against a policy. Escalations wait for a human, and every
decision lands in a tamper-evident, hash-chained audit trail.

This package installs the `voscus` command-line tool, the Voscus server, and the
`voscus_sdk` Python client.

> **Status: early preview (0.x).** It is usable, but interfaces may change
> between minor versions.

## Install

Requires Python 3.12+.

```bash
pip install voscus-cli
voscus --help
```

`python -m voscus ...` is equivalent to `voscus ...`.

## Commands

| Command | What it does | Needs |
|---|---|---|
| `voscus evaluate` | Preview a decision for one action. Nothing is saved. | nothing |
| `voscus approvals list / approve / reject` | Review and resolve pending human approvals | a running server |
| `voscus audit log` | Read (and `--verify`) the audit trail. Read-only. | the server's database file |
| `voscus executions get <ID>` | Show one execution record. Read-only. | the server's database file |
| `voscus demo` | Watch Voscus stop a rogue coding agent, end to end. | Git |

Each command has `--help` and supports `--json`.

## See it in 60 seconds

```bash
voscus demo
```

A coding agent commits normal work, tries to commit a hard-coded AWS key, then
drops a teammate's commit and force-pushes `main`. Voscus allows the first,
blocks the key before Git runs, and pauses the force push until **you** approve
or reject it. Everything runs for real in a temporary folder: a Git repository,
the policy engine, a local Voscus server and the audit trail. Needs Git on your
`PATH`; add `--auto` to have the human decisions made for you.

## Use it with Claude Code

```bash
cd your-project
voscus init          # this project, just you
voscus init --user   # or: every project you open in Claude Code
```

Start a new Claude Code session. Before every Bash, PowerShell, Write, Edit and
MCP tool call, Voscus checks what the call would actually do:

- **Blocked:** writing a credential into a file or command, `rm -rf /` or `~`,
  touching Voscus's own policy and audit trail.
- **Asks you first:** recursive deletes, `git reset --hard`, force pushes,
  history rewrites, `sudo`, `curl ... | sh`, writes outside the project or to
  `.env`, keys, CI config and Claude Code's own settings.
- **MCP tools:** high-impact ones (merge, push, deploy, delete, publish, grant...)
  ask you first; a credential in their arguments is blocked.
- **Everything else** runs under Claude Code's normal permissions: Voscus never
  auto-approves anything.

Every decision is recorded in `.voscus/audit.db`
(`voscus audit log --db .voscus/audit.db --verify`). The rules are in
`.voscus/claude-code-policy.yaml`; edit them to suit your project.
`voscus init --remove` takes the hooks out again.

## Quickstart

### 1. Preview a decision (no server)

Save this as `action.json`:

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

```bash
voscus evaluate --action-json action.json
```

This prints the decision, risk scores, blast radius, triggered rules, and an
explanation. Without `--policy`, it uses the default policy that ships with the
package.

### 2. Start a local server

The values below are examples. **Generate your own random secrets** (32+
characters) for anything beyond your laptop.

```bash
# macOS/Linux. On PowerShell use:  $env:NAME = "value"
export VOSCUS_DB_PATH=data/voscus.db
export VOSCUS_AGENT_KEYS="agent-1=local-agent-key-change-me-0000000000"
export VOSCUS_OPERATOR_KEYS="alice=local-operator-key-change-me-00000000"
export VOSCUS_CURSOR_SIGNING_KEY="local-cursor-key-change-me-000000000000"
export VOSCUS_POLICY_PATH="$(python -c "import pathlib, voscus; print(pathlib.Path(voscus.__file__).parent / 'bundled_policies' / 'default.yaml')")"

flask --app voscus.app:create_app run --port 5000 --without-threads
```

Keep `--without-threads`. The server holds one database connection per process,
and the threaded development server would make database requests fail with
`500`. For production, install `pip install "voscus-cli[server]"` (gunicorn,
Linux/macOS) and run a single worker.

### 3. Have an agent request something risky

`POST /decisions` records a decision. A production config change escalates
under the default policy:

```bash
curl -X POST http://127.0.0.1:5000/decisions \
  -H "Authorization: Bearer local-agent-key-change-me-0000000000" \
  -H "Idempotency-Key: quickstart-1" \
  -H "Content-Type: application/json" \
  -d '{"action": {"agent_id": "agent-1", "action_type": "config_change",
       "execution_scope": "production", "target_system": "kubernetes",
       "target_resource": "cluster:prod",
       "context": {"goal": "Change config", "plan": null, "environment": "production"},
       "permissions": {"roles": ["engineer"], "can_override": false, "requires_approval": false},
       "reversibility": {"is_reversible": true, "difficulty": "easy", "time_estimate": null},
       "payload": {}}}'
```

In Python, agents use the bundled client: `from voscus_sdk import VoscusClient`.

### 4. Approve it as a human, then check the audit trail

```bash
export VOSCUS_API_URL=http://127.0.0.1:5000
export VOSCUS_OPERATOR_KEY=local-operator-key-change-me-00000000
export VOSCUS_DB_PATH=data/voscus.db

voscus approvals list
voscus approvals approve <ID> --reason "Reviewed the change"
voscus audit log --verify
```

`audit log --verify` checks the whole hash chain and prints `Audit chain: valid`.

## Python SDK

The same package includes `voscus_sdk`, a typed client for agents. An agent
asks before acting, and if the policy escalates, it waits for a human:

```python
from voscus_sdk import VoscusClient
from voscus_sdk.models.decisions import DecisionOutcome

action = {
    "agent_id": "agent-1", "action_type": "config_change",
    "execution_scope": "production", "target_system": "kubernetes",
    "target_resource": "cluster:prod",
    "context": {"goal": "Change config", "plan": None, "environment": "production"},
    "permissions": {"roles": ["engineer"], "can_override": False, "requires_approval": False},
    "reversibility": {"is_reversible": True, "difficulty": "easy", "time_estimate": None},
    "payload": {},
}

with VoscusClient(api_key="local-agent-key-change-me-0000000000",
                  base_url="http://127.0.0.1:5000") as client:
    decision = client.decisions.create(action, idempotency_key="change-config-1")

    if decision.decision is DecisionOutcome.BLOCK:
        raise SystemExit(f"Blocked: {decision.explanation}")

    if decision.requires_approval:
        print("Waiting for a human. Run: voscus approvals approve", decision.approval_id)
        client.wait_for_approval(decision.approval_id, timeout=600)

    print("Approved. Safe to proceed.")
```

`wait_for_approval` returns once the approval is granted. It raises a typed
exception if the approval is rejected, expires, or is cancelled, and
`VoscusApprovalWaitTimeoutError` if your own timeout runs out first. An agent's
key can read only its **own** approvals. Approving and rejecting always need an
operator key: use the `voscus approvals` CLI or `VoscusOperatorClient`.

Reuse the same `idempotency_key` when you retry a request after a timeout, so the
decision is recorded only once.

## Configuration reference

| Variable | Used by | Purpose |
|---|---|---|
| `VOSCUS_DB_PATH` | server, `audit`, `executions` | SQLite database file (default `data/voscus.db`) |
| `VOSCUS_POLICY_PATH` | server, `evaluate` | Policy YAML file |
| `VOSCUS_AGENT_KEYS` | server | `agent_id=key[,...]` credentials for agents |
| `VOSCUS_OPERATOR_KEYS` | server | `operator_id=key[,...]` credentials for human reviewers |
| `VOSCUS_CURSOR_SIGNING_KEY` | server | 32+ byte secret, required for `approvals list` |
| `VOSCUS_API_URL` | `approvals` | Server URL |
| `VOSCUS_OPERATOR_KEY` | `approvals` | One operator's key (never passed as a flag, so it stays out of shell history) |

**Policy choice for `evaluate`:** `--policy`, else `$VOSCUS_POLICY_PATH`, else
`./policies/default.yaml` if it exists, else the bundled default. A policy you
chose that is missing or invalid is an error. It is never silently replaced by
the default.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success (including "nothing found" in lists) |
| `1` | Operational failure: policy, database, server, or authentication |
| `2` | Usage error: bad flags or invalid input file |
| `3` | `executions get`: no such execution |

## License

Apache License 2.0.
