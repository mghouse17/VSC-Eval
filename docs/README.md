# Voscus documentation

Start with **Getting started**, then read whichever area you are working on.
Documents marked *normative* define contracts that tests enforce.

## Getting started

| Document | What it covers |
|---|---|
| [Claude Code](claude-code.md) | Check every Claude Code action before it runs: `voscus init`, the rules, the audit trail |
| [CLI reference](cli.md) | Install, the 5-minute quickstart, every `voscus` command, flag and exit code |
| [HTTP API reference](api.md) | Every route, its authentication, request and response shapes, and errors |
| [Deployment](deployment.md) | Docker and Docker Compose, configuration, volumes, backup, and upgrades |
| [Python SDK](../src/voscus_sdk/README.md) | The `voscus_sdk` client: decisions, approvals, executions, retries |

## How decisions are made

| Document | What it covers |
|---|---|
| [Action schema](action_schema.md) | The canonical `Action` an agent submits |
| [Action types](action_types.md) | Action types and execution scopes |
| [Policy format](policy_format.md) | Writing policy YAML: hard blocks, approval rules, warnings |
| [Decision engine](decision_engine.md) | How policy, risk and blast radius combine into ALLOW / WARN / ESCALATE / BLOCK |
| [Risk scoring](risk_scoring.md) | The risk dimensions and how they are weighted |
| [Blast radius](blast_radius.md) | Estimating what an action can affect and how hard it is to undo |
| [Explanation engine](explanation_engine.md) | The human-readable explanation attached to every decision |
| [Trust boundary](trust_boundary.md) | Unverified input versus connector-observed facts |

## Human approval and execution

| Document | What it covers |
|---|---|
| [Approvals](approvals.md) | The approval lifecycle API, agent read access, expiration, single-use authorization |
| [Execution state machine](execution-state-machine.md) | Execution states, transitions and leases |
| [Agent runtime](agent-runtime.md) | The governed in-process loop: decide, wait for approval, execute, report |
| [Database](database.md) | Schema, migrations, and the tamper-evident audit chain |
| [Domain model](domain-model.md) | Canonical records: actions, decisions, approvals, executions |

## Governed capabilities

| Document | What it covers |
|---|---|
| [Guarded filesystem](guarded-filesystem.md) | Mediated file operations: threat model, guarantees, limits |
| [Guarded shell](guarded-shell.md) | Argv-only command execution with executable trust and output bounds |
| [Guarded Git](guarded-git.md) | Structured commit and push with server-owned identity |
| [GitHub gateway](github-gateway.md) | Typed, governed GitHub mutations with server-owned credentials |
| [GitHub connector](connectors/github.md) | Webhook normalization into canonical actions |
| [Trusted observers](trusted-observers.md) | Scanning proposed content before execution |
| [Shared HTTP transport](transport.md) | The outbound HTTP layer used by connectors |

## Operating and verifying

| Document | What it covers |
|---|---|
| [Phase 1 enforcement contract](phase1-enforcement-contract.md) | *Normative.* What the containment boundary guarantees, and where it stops |
| [Phase 2 scope](phase2-scope.md) | *Normative.* Sessions, runs, projects and ownership |
| [Outage behavior](outage-behavior.md) | *Normative.* Every mutation fails closed when Voscus cannot answer |
| [Testing guide](testing.md) | Test markers, the integration suite, golden decision cases |

## Background

| Folder | What it holds |
|---|---|
| [audits/](audits/) | Full-codebase audit and the remediation checklist that followed it |
| [archive/](archive/) | Superseded design snapshots, kept for history; not authoritative |
