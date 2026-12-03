# Voscus

**Runtime guardrails for AI agents.** Voscus checks what an autonomous agent is
about to do *before* it happens, and decides **ALLOW**, **WARN**, **ESCALATE**
(wait for a human) or **BLOCK**. Every decision, approval and execution is written
to a tamper-evident, hash-chained audit trail.

Coding agents can now push to production, rewrite Git history, and touch secrets.
Voscus sits between the agent and those actions: a deterministic policy engine
(no LLM in the loop), human approval for risky changes, and an enforcement layer
that holds the credentials, so the agent never does.

```bash
pip install voscus-cli
voscus --help
```

> **Status:** early preview (`0.x`). The decision engine, approvals, audit trail,
> CLI and SDK are usable today; the Phase 1 enforcement boundary is in progress
> (see [what it does and does not claim yet](docs/phase1-enforcement-contract.md)).

## How it works

```mermaid
flowchart LR
    A[AI agent] -->|proposed action| V{Voscus}
    V -->|policy + risk + blast radius| D[Decision]
    D -->|ALLOW / WARN| E[Execute]
    D -->|ESCALATE| H[Human reviews in CLI]
    H -->|approve| E
    H -->|reject| X[Never runs]
    D -->|BLOCK| X
    E --> L[(Hash-chained audit log)]
    H --> L
    X --> L
```

1. The agent describes what it wants to do as a canonical **Action**: type, scope,
   target, reversibility, payload.
2. Voscus evaluates it against a YAML **policy**, scores **risk**, and estimates
   **blast radius**. The result is deterministic and explained in plain language.
3. **ESCALATE** creates an approval. The agent waits; an operator approves or
   rejects it from the `voscus` CLI.
4. Everything lands in an append-only audit chain that `voscus audit log --verify`
   can prove has not been altered.

## Quick start

The [CLI quickstart](docs/cli.md#quickstart) goes from install to a resolved
approval in a verified audit trail in about five minutes. The short version:

```bash
voscus evaluate --action-json action.json      # preview a decision, no server needed
voscus approvals list                          # what is waiting for a human?
voscus approvals approve <ID> --reason "..."   # resolve it
voscus audit log --verify                      # prove the trail is intact
```

Agents use the bundled Python SDK:

```python
from voscus_sdk import VoscusClient

with VoscusClient(api_key="...", base_url="http://127.0.0.1:5000") as client:
    decision = client.decisions.create(action, idempotency_key="change-1")
    if decision.requires_approval:
        client.wait_for_approval(decision.approval_id, timeout=600)
```

## What's included

| Area | What it does | Docs |
|---|---|---|
| Decision engine | Deterministic policy, risk scoring and blast radius; every decision explained | [Decision engine](docs/decision_engine.md), [Policy format](docs/policy_format.md) |
| Human approvals | Escalations with expiry, single-use authorization, agent waiting, operator CLI | [Approvals](docs/approvals.md) |
| Audit trail | Append-only, hash-chained record of actions, decisions, approvals and executions | [Database](docs/database.md) |
| Executions | State machine with fenced leases, idempotent retries, and crash recovery | [Execution state machine](docs/execution-state-machine.md) |
| Guarded filesystem | Mediated file operations with preflight, TOCTOU revalidation, atomic writes | [Guarded filesystem](docs/guarded-filesystem.md) |
| Guarded shell | Argv-only commands, executable trust by path + hash, bounded and redacted output | [Guarded shell](docs/guarded-shell.md) |
| Guarded Git | Commit and push with independent force-push and protected-branch detection | [Guarded Git](docs/guarded-git.md) |
| GitHub gateway | Typed GitHub operations; the gateway holds the token, the agent never does | [GitHub gateway](docs/github-gateway.md) |
| Content observers | Inspect the real diff before it runs, e.g. BLOCK a commit containing a credential | [Trusted observers](docs/trusted-observers.md) |
| Containment | Split-role Docker deployment behind a default-deny router | [Enforcement contract](docs/phase1-enforcement-contract.md) |
| Fail closed | If Voscus cannot answer, no mutation proceeds | [Outage behavior](docs/outage-behavior.md) |

## Running the server

**From a checkout** (Python 3.12+), in a virtual environment:

```bash
pip install -e .
flask --app wsgi run --port 5000 --without-threads
```

Keep `--without-threads`: the server holds one SQLite connection per process, and
the threaded development server would make database requests fail.

**With Docker** (local topology):

```bash
docker compose up --build
```

This runs the API with gunicorn as a non-root, single-worker process (enforced at
startup), keeps SQLite in a named volume, and mounts `./policies` read-only. It is
the development topology and is labelled *nonconforming*: the Phase 1 enforcement
boundary uses the containment overlay, which splits the backends, keeps every
credential file-backed and held by the one role entitled to it, and isolates the
agent from the workspace, database, provider credentials and direct egress:

```bash
docker compose -f docker-compose.yml -f docker-compose.containment.yml \
  --profile containment up --build
```

See [Deployment](docs/deployment.md) for configuration, secrets, running the CLI
against a container, backup and upgrades.

## Demos

Each demo runs end to end on your machine:

```bash
python examples/agent_runtime_demo.py     # a normal edit, plus a destructive command escalated and rejected
python examples/approval_demo.py          # approve resumes execution; reject prevents it
python examples/trusted_observer_demo.py  # a planted credential in a commit is BLOCKed before it runs
python examples/guarded_git_demo.py       # a force push to a protected branch is escalated
python examples/github_gateway_demo.py    # seven governed GitHub scenarios
```

## Documentation

Everything is indexed in **[docs/](docs/README.md)**: the
[CLI](docs/cli.md), [HTTP API](docs/api.md), [Python SDK](src/voscus_sdk/README.md),
[deployment](docs/deployment.md), and the design of each component.

## Project layout

```text
src/voscus/          server: Flask app, decision engine, approvals, audit DB, guarded capabilities
src/voscus_sdk/      typed Python client for agents and operators
policies/            default and example policies
config/              machine-readable enforcement contract (checked by tests)
containment/         default-deny router for the containment deployment
schemas/             JSON schemas for the canonical records
examples/            runnable end-to-end demos
docs/                user, API and design documentation
tests/               unit, integration, contract and Docker tests
scripts/             test runners, release evidence and deployment verification
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, the quality gates
(tests, coverage floor, pylint 10.00), and conventions. Three CI jobs must pass on
every change: `lint-test-build`, `docker-containment` and `phase1-release-evidence`.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
