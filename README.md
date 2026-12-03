# Voscus

[![CI](https://github.com/mghouse17/VSC-Eval/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/mghouse17/VSC-Eval/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/voscus-cli)](https://pypi.org/project/voscus-cli/)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)](https://pypi.org/project/voscus-cli/)
[![License: Apache-2.0](https://img.shields.io/github/license/mghouse17/VSC-Eval)](LICENSE)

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
voscus demo                                    # watch Voscus stop a rogue coding agent (needs Git)
voscus evaluate --action-json action.json      # preview a decision, no server needed
voscus approvals list                          # what is waiting for a human?
voscus approvals approve <ID> --reason "..."   # resolve it
voscus audit log --verify                      # prove the trail is intact
```

**Using Claude Code?** Run `voscus init` in your project (or `voscus init --user`
for every project) and start a new session. Every Bash, Write, Edit and MCP tool
call is then checked before it runs: credentials and
`rm -rf /` are blocked, force pushes and `curl | sh` ask you first, and every
decision lands in a local audit trail. See [Claude Code](docs/claude-code.md).

Your own agents use the bundled Python SDK:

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
| **Claude Code** | `voscus init` checks every Bash, Write and Edit call in your own Claude Code session before it runs | [Claude Code](docs/claude-code.md) |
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

## Results

Each result below is reproducible from `benchmarks/` against the real Flask
server, SQLite database and `voscus_sdk` client. Local measurements on a 4-core
Linux VM (Python 3.13, single worker), not production numbers.

### 1. No retry runs an action twice

`python -m benchmarks.replay_harness --actions 1000`

The REST API and SDK use idempotency keys, a durable operation ledger and
fenced leases. The harness sends every request through a fault-injecting
transport, so the SDK retries and the simulated agent re-submits; every action
is then replayed sequentially and from several threads at once. A server-side
counter records how many times the executor actually performed each action.

| Measured | Result |
|---|---|
| HTTP requests (replay, concurrency and retries) | **12,668** |
| Injected failures | **5,668** (2,554 lost responses after the server finished, 1,219 connect timeouts, 1,895 × 503) |
| Actions run more than once | **0 of 1,000** |
| Replies naming a different operation for the same key | 0 |
| Audit hash chain | valid (19,554 events) |

Also verified separately: 5,000 simultaneous duplicate requests over HTTP to
gunicorn (100 keys × 50) produced exactly 100 decisions.

### 2. Every filesystem, shell and Git action is checked before it runs

A deterministic policy, risk and blast-radius pipeline decides ALLOW, WARN,
ESCALATE or BLOCK before any side effect. Each `/decisions` call also persists
the action, decision, audit events and ledger row in one transaction.

| Measured (10,000 mixed action evaluations) | Result |
|---|---|
| Latency over HTTP | p50 3.4 ms · **p95 7.1 ms** · p99 9.0 ms (budget: p95 < 150 ms) |
| Outcome mix | 33% ALLOW · 24% WARN · 36% ESCALATE · 7% BLOCK |
| Credential scanner, 3,000 planted secrets (6 types) | 3,000 detected; 0 false positives across 177 source files |
| Audit tampering, 100 single-row edits | 100 detected; direct `UPDATE`/`DELETE` refused |

### 3. Six-layer provenance: every action is traceable end to end

`python -m benchmarks.provenance_reconstruction --workflows 5000`

Every agent action sits in one chain, under a Project:

**Session → Run → Action → Decision → Approval → Execution**

The harness generates workflows that cover every outcome (WARN writes, ESCALATE
approved by a named operator, ESCALATE rejected, BLOCKed credential writes), then
ignores its own ground truth and rebuilds each workflow from the database alone:
the hash-chained audit log supplies all six layers and the final outcome, and
the `actions` row supplies which Run an Action belongs to. That link is
write-once (database triggers refuse any re-parenting) and is committed in the
same transaction as the Action's audit event, so it can't drift from the chain. A workflow counts only if every layer matches,
including that approved work ran exactly once and rejected or blocked work never
ran. Small-scale runs reconstruct 100% of workflows; the 5,000-workflow result
is recorded here once that run is captured.

## Roadmap

1. **Claude Code integration.** A `voscus hook` PreToolUse adapter and `voscus init`
   so Claude Code's shell, edit and write actions go through the policy engine
   locally, with no server to run, plus a default policy pack.
2. **Approval inbox.** Approve or reject escalations from Slack or a web page
   instead of the CLI/API.
3. **Session timeline.** `GET /sessions/{id}/timeline` and `voscus sessions` /
   `runs` / `projects` CLI commands on top of the lineage that already exists
   (hierarchy enforcement, `action_relationships`).
4. **Benchmarks in CI** so these results are re-measured on every release.

The detailed, checked-off version of this list is [PLANS.md](PLANS.md).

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
benchmarks/          reproducible replay, latency and provenance benchmarks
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
