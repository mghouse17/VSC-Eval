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
See [docs/deployment.md](docs/deployment.md) for containment secret files,
configuration, volumes, backup, upgrade steps, CLI write-safety rules, and
limitations.

**What the enforcement boundary claims, and where it stops**, is normative in
[docs/phase1-enforcement-contract.md](docs/phase1-enforcement-contract.md): the
16 typed external mutations, the default-deny router, the per-role startup
refusals under `VOSCUS_PHASE1_ENFORCEMENT`, what the live Docker proof does and
does not establish, and the external gates that are recorded as **not
complete**. Ordinary local development is deliberately outside that boundary and
is labelled *nonconforming* rather than treated as production-safe.

> Voscus currently requires single-worker deployment, enforced at startup:
> `gunicorn.conf.py` pins `workers = 1` and its `on_starting` hook aborts the
> boot if the effective worker count is anything other than 1, so a
> `--workers N` override fails fast rather than silently running. Horizontal
> scaling requires coordinated policy distribution and a database architecture
> that supports multiple application processes.

## Policy Reload Semantics

Phase 0 policy reloads are process-local. `POST /admin/reload-policy` reparses
the configured policy file and swaps the in-memory policy for the running process.
Multi-worker deployments are **unsupported** in Phase 0: `create_app()` raises
`RuntimeError` at startup if `VOSCUS_WORKERS` is set to any value other than `1`.
The `/health` and `/admin/reload-policy` responses include the in-process provider
version to make the loaded policy visible during operations.

## Connectors

Connectors translate external system events into canonical Voscus `Action` objects
plus trusted `ConnectorObservation` facts. The first connector is GitHub
(`voscus.connectors.github.GitHubConnector`), covering `push`, `pull_request`,
`create`, and `delete` webhook events. Normalization is deterministic, makes no
network requests, and contains no policy logic. Verified deliveries are ingested
over HTTP at `POST /webhooks/github` (HMAC-authenticated), which evaluates the
event with its trusted observation (`facts_source=connector_observed`) and
persists an audited decision — the only path that produces connector-observed
decisions. See [docs/connectors/github.md](docs/connectors/github.md) for the
event mapping and trust model and [docs/api.md](docs/api.md) for the route.

## Guarded Filesystem

The optional in-process guarded filesystem capability (`voscus.guarded_files`)
mediates agent/connector `read/write/delete/mkdir/rename/move` actions through
the same policy/decision pipeline and tamper-evident audit chain. Each operation
passes side-effect-free preflight (workspace containment, symlink/special-file
rejection, `.git`/`.voscus` protection, split Git-state inspection, categorized
sensitivity, bounded impact, reversibility), is bound to request **and**
assessment fingerprints, is revalidated immediately before execution (TOCTOU),
and is executed with atomic, no-clobber, recoverable primitives. Enabled by
setting `VOSCUS_WORKSPACE_ROOT`; it fails closed when unconfigured and never
blocks Voscus startup. See
[docs/guarded-filesystem.md](docs/guarded-filesystem.md) for the threat model,
guarantees, configuration, failure codes, and limitations.

## Guarded Shell

The optional in-process guarded shell capability (`voscus.guarded_shell`)
mediates execution of external programs through the same policy/decision pipeline
and audit chain. It is **argv-only** (`shell=False`; raw shell strings and
`bash -c`/`python -c`/interactive interpreters are blocked), establishes
executable trust by canonical path + hash (never basename), classifies interpreter
modes, builds a minimal allowlisted environment with keyed-HMAC secret bindings,
binds each run to request + assessment fingerprints and a single-use capability,
revalidates immediately before spawn, contains the process tree with verified
termination on timeout, bounds and redacts output, and observes bounded
filesystem drift. It reuses the shared execution-capability mechanism
(`voscus.capabilities`, shared with guarded files) and the guarded-filesystem path
assessors. Enabled by `VOSCUS_WORKSPACE_ROOT` + `VOSCUS_SHELL_HMAC_KEY`; fails
closed when unconfigured. See [docs/guarded-shell.md](docs/guarded-shell.md).

## Agent Runtime

The optional in-process agent runtime (`voscus.agent_runtime`) wires the
`guarded_files` and `guarded_shell` connectors into one governed execution loop:
for every guarded operation it evaluates and **persists** the decision before any
side effect, respects it (`ALLOW`/`WARN` execute automatically, `ESCALATE` waits
for a human approval, `BLOCK` aborts), reports the execution through the existing
`ExecutionService` lifecycle, and links decision → approval → execution → result
in the shared tamper-evident audit chain. It reuses all existing infrastructure —
no second decision engine, approval system, execution engine, or audit pipeline —
and, being server-side, never imports `voscus_sdk`. Capability issuance stays with
the connectors; the runtime only coordinates. Run
`python examples/agent_runtime_demo.py` for an end-to-end walkthrough (a normal
edit alongside a destructive command that is escalated and rejected). See
[docs/agent-runtime.md](docs/agent-runtime.md) for the run sequence, approval
mechanism, linkage/audit traversal, reconciliation semantics, and failure
vocabulary.

## Approval Lifecycle API

The Approval Lifecycle API (`GET/POST /approvals…`) is the operator interface for
reviewing high-risk actions before they execute. It is a **read-only governance
projection** over the existing approval lifecycle — it never evaluates policy or
recomputes risk; it lists and inspects pending approvals with rich, deterministic
governance context (human summary, matched rules, risk dimensions, blast radius,
repository context, expiration, and immutable history) and resolves them through the
existing compare-and-swap + audit chain, so a blocked `AgentRuntime` resumes only after
approval and rejected/cancelled/expired approvals never execute. Exactly one terminal
outcome is possible per approval. Expiration is opt-in via `VOSCUS_APPROVAL_TTL_SECONDS`
(off by default, enforced lazily on the server clock). Operator-authenticated
(`X-Voscus-Admin-Key`); the `voscus_sdk` approvals resource covers
`list/get/wait/approve/reject/cancel`. Run `python examples/approval_demo.py` for an
end-to-end walkthrough (approve resumes execution; reject prevents it). See
[docs/approvals.md](docs/approvals.md).

## Guarded Git

The optional in-process guarded git capability (`voscus.guarded_git`) mediates
`git commit` and `git push` through the same policy/decision pipeline, execution
lifecycle, approval workflow, and audit chain, driven end-to-end by the agent
runtime. It is a **local** connector that independently detects **force pushes**,
**non-fast-forward / history rewrites**, and **protected-branch** pushes — never
trusting the caller's `--force` flag — using a bounded, read-only `git ls-remote`
to observe the true remote tip (fail closed to ESCALATE when unverifiable).
`--force-with-lease` is validated against the trusted observed OID (never
downgraded to `--force`); commit authorization binds to the approved staged tree
(re-verified before execution and confirmed by the post-commit tree + parent);
single-use capabilities are consumed after claim; and git runs with `shell=False`,
a fixed trusted binary, a validated argv, and controlled (disabled) hooks. Enabled
by `VOSCUS_WORKSPACE_ROOT`; fails closed when unconfigured. Run
`python examples/guarded_git_demo.py` for a walkthrough (normal commit + push
alongside a force push to a protected branch being escalated and rejected). See
[docs/guarded-git.md](docs/guarded-git.md).

## Trusted Content Observers

The trusted content observers (`voscus.observers`) are a narrow, high-signal layer
that inspects the **actual proposed content** of a guarded operation — the staged
Git diff, the bytes about to be written, and non-Git parsed shell commands — **before
it executes**, and folds derived risk facts (credential detection, sensitive paths,
diff magnitude, force-push / history-rewrite) into the connectors' **existing**
`ConnectorObservation` / `payload.observed` seam (`facts_source = connector_observed`)
so the existing policy engine decides. It adds **no** second policy/risk/execution/
audit system: the observer **reports facts, policy decides**. Secret **values** are
never persisted, logged, audited, or put in exceptions — findings carry only
booleans, type names, counts, and digests, bounded and fail-closed. The headline: an
agent proposing a commit whose real staged diff contains a credential is **BLOCKed
before the commit executes**. Run `python examples/trusted_observer_demo.py` for a
walkthrough (planted credential → BLOCK/not-executed, CI-workflow change → ESCALATE,
benign edit → ALLOW, large deletion → WARN, audit chain verified). See
[docs/trusted-observers.md](docs/trusted-observers.md).

## GitHub Gateway

The optional GitHub gateway (`voscus.github_gateway`) is the **exclusive credential +
API boundary** for governed GitHub operations: agents hold **no** GitHub token and
submit **typed** requests (create/update/merge PR, delete branch, update content,
dispatch workflow, create release), which the gateway normalizes, independently
observes, evaluates through the existing decision engine, and forwards **only when
authorized** (ALLOW/WARN automatically, ESCALATE after operator approval, BLOCK
never), returning the real upstream result. Security-critical remote state is
revalidated immediately before any mutation (stale ⇒ reject); single-use capabilities
are consumed after claim; idempotent retries never double-mutate (an atomic ledger
claim is the authority); raw content and secret workflow inputs are never persisted
(only digests); and the token never appears in logs, audit, results, or exceptions.
It reuses the shared audit chain and is built on `voscus.transport` (the server's
single injectable `httpx`-backed transport — see [docs/transport.md](docs/transport.md))
so it never imports `httpx` directly. **Credential isolation is guaranteed by
construction; full direct-network blocking requires deployment-level egress
controls.** Run `python examples/github_gateway_demo.py` for a seven-scenario
walkthrough. See [docs/github-gateway.md](docs/github-gateway.md).

The separate `examples/github_gateway_real_demo.py` exercises the same gateway
against a deliberately public, disposable repository. It is resumable and
fail-closed: repository creation requires an exact interactive confirmation,
existing remote state is reused only when its identity and contents match, and
repository deletion is never automatic. The real demo currently requires a public
repository because the gateway cannot inspect private repositories. See
[Real public-repository demo](docs/github-gateway.md#real-public-repository-demo)
for setup, permissions, operator modes, and cleanup.

The separate `examples/github_pr_security_real_demo.py` inspects an operator-prepared
disposable public PR at its exact head SHA, reuses the trusted credential observer,
and proves the GitHub policy returns `BLOCK` without forwarding a merge. It requires
an exact disposable repository identity and interactive repo/PR confirmation; raw PR
content remains ephemeral. See
[Real PR credential-block demo](docs/github-gateway.md#real-pr-credential-block-demo).

## CLI

`python -m voscus evaluate --action-json action.json` locally preview-evaluates
a canonical `Action` through the same engine path as `POST /evaluate` — no
connector observation, `facts_source=unverified_input`, nothing persisted. Run
it from the repository root (the default `--policy` path is resolved relative
to the current working directory) or pass `--policy path/to/policy.yaml`
explicitly.

`python -m voscus approvals list|approve|reject` reviews and resolves
pending human approvals (`ESCALATE` decisions) against an existing,
schema-current database — it never creates one. Resolution is atomic and
fail-closed: a resolution whose own audit event can't be fully verified
rolls back entirely.

`python -m voscus audit log` is a strictly read-only inspector for the
audit trail, opened against a genuine SQLite `mode=ro` connection.
Supports `--agent`/`--days`/`--action-type`/`--decision`/`--limit`
filters (logical AND), `--json`, and `--verify` for full audit-chain hash
verification. See [docs/cli.md](docs/cli.md) for flags, exit codes,
and examples.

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
the `actions` table supplies the one link the audit snapshot does not carry
(which Run an Action belongs to). A workflow counts only if every layer matches,
including that approved work ran exactly once and rejected or blocked work never
ran. Small-scale runs reconstruct 100% of workflows; the 5,000-workflow result
is recorded here once that run is captured.

## Roadmap

1. **Claude Code integration.** A `voscus hook` PreToolUse adapter and `voscus init`
   so Claude Code's shell, edit and write actions go through the policy engine
   locally, with no server to run, plus a default policy pack.
2. **Approval inbox.** Approve or reject escalations from Slack or a web page
   instead of the CLI/API.
3. **Session/Run in the audit snapshot.** Record an action's Session and Run in
   its hash-chained audit event, so provenance needs no relational lookup.
4. **Phase 2 lineage** from `PHASE2_SPEC.md`: `parent_action_id`,
   `action_relationships`, and session timeline routes.
5. **Benchmarks in CI** so these results are re-measured on every release.

## Project Structure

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
