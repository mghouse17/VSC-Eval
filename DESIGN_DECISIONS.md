# Design Decisions

The big calls behind Voscus, why we made them, and what they cost us. Voscus is a
two-founder project; "we" is the team, "I" marks work I drove myself. Each entry
points at the code or doc that implements it.

---

## 1. Product shape

### D1. Decide before execution, not detect after
**Decision.** Voscus sits in the path of every agent action and decides before
anything happens. Most agent-security tools observe and alert afterwards.
**Why.** A force push to `main` or a committed AWS key can't be "detected" back into
not having happened. For an autonomous agent the only useful control point is
before the side effect.
**Cost.** We're in the latency path (so the engine has to be fast; p95 is 7 ms
locally) and every integration has to route through us, which is the hardest part
of adoption.
**Where.** `src/voscus/agent_runtime/runtime.py`, `docs/agent-runtime.md`.

### D2. Four outcomes, not allow/deny
**Decision.** ALLOW, WARN, ESCALATE, BLOCK. ESCALATE pauses the agent until a named
human approves or rejects.
**Why.** Binary allow/deny forces a bad choice for risky-but-legitimate work
(overwriting a tracked file, editing CI): either block useful work or let it through
silently. WARN keeps low-risk work moving but visible; ESCALATE puts a human exactly
where judgment is needed.
**Cost.** Approvals add a whole subsystem: expiry, single use, provenance, replay.
**Where.** `src/voscus/engine/decision_engine.py`, migration `003_escalate_rename.sql`.

### D3. A deterministic engine, no LLM in the decision path
**Decision.** Policy is YAML rules plus risk scoring, blast radius and a pipeline of
"decision floors" (invariants that can only raise a decision, never lower it).
**Why.** A security decision has to be reproducible, explainable and testable. The
same action always gets the same answer, which is what makes golden tests and audit
replays meaningful. It's also why decisions take milliseconds.
**Cost.** Rules can't understand intent. We cover that with trusted observers (D4)
and by escalating to humans rather than guessing.
**Where.** `src/voscus/engine/`, `docs/decision_engine.md`, `policies/*.yaml`.

### D4. Observers report facts, policy decides
**Decision.** Connectors and content observers only report facts (a credential is
in the staged diff, this push is non-fast-forward, 400 lines deleted), stamped
`facts_source=connector_observed`. Only the policy engine turns facts into decisions.
**Why.** It keeps one place where decisions are made, and it lets us refuse to trust
what the agent says about itself. Guarded git detects a force push by reading the real
remote tip with `git ls-remote`, not by checking whether the agent passed `--force`.
**Cost.** Observers have to be bounded (bytes, time, match count) and fail closed when
they can't finish, or a huge diff becomes a bypass.
**Where.** `src/voscus/observers/`, `src/voscus/engine/provenance.py`,
`docs/trust_boundary.md`.

---

## 2. Correctness when things fail

### D5. Exactly-once through caller idempotency keys and a ledger
**Decision.** Every mutation requires a caller-supplied idempotency key. The server
claims an operation ledger row before doing any work; a retry with the same key
replays the stored result, and the same key with a different request is a conflict.
**Why.** Agents retry constantly: timeouts, crashes, restarts. Without this, a lost
response means the agent runs `git push` or "create PR" twice. The audit originally
reproduced exactly that.
**Cost.** Every API and SDK call carries a key, and the ledger has its own state
machine (claimed → evaluated → responded, plus leases).
**Where.** `src/voscus/db/operation_ledger.py`, `tests/test_mutation_adversarial_matrix.py`
(45 cells), `benchmarks/replay_harness.py`.

### D6. "Unknown" is a real state
**Decision.** If an action was dispatched and we can't tell whether it took effect,
the execution becomes `unknown`. Never "failed" (it may have happened) and never
retried automatically (it may happen twice).
**Why.** Guessing in either direction is how double payments and lost commits happen.
Saying "we don't know" durably and visibly is the only honest option.
**Cost.** Someone has to resolve unknowns, which is why D7 exists.
**Where.** `AgentRuntime._persist_unknown`, `GitHubGateway._persist_unknown`,
`docs/outage-behavior.md`.

### D7. Automatic recovery only from evidence that proves who did it
**Decision.** The reconciler resolves an unknown GitHub operation on its own only
when the observed state carries a server-minted correlation ID: a
`Voscus-Operation-Id` trailer on the commit, or a correlation input on a workflow
run. "The final state looks right" isn't enough; those cases go to an operator.
**Why.** If someone else made the same change, final-state matching would record
our operation as successful when it wasn't. We grade evidence
(`operation_correlated`, `preflight_transition`, `final_state_only`,
`effect_absent`) and only the strongest resolves automatically.
**Cost.** Only 2 of 7 GitHub operations can recover automatically. PR metadata edits
can't be attributed with GitHub's API at all, so they stay operator-resolved by design.
**Where.** `src/voscus/github_gateway/recovery.py`, `reconcile.py`.

### D8. Leases with fencing tokens
**Decision.** Work is owned through expiring leases with monotonically increasing
fencing tokens, and every terminal write checks the token.
**Why.** A worker that stalls and comes back after its lease expired must not
overwrite the result of the worker that took over.
**Where.** migration `025_execution_leases.sql`, `src/voscus/db/lease_heartbeat.py`.

### D9. Database retries only through a closed set of safe operations
**Decision.** Retrying on `SQLITE_BUSY` is only possible through named operations in
`voscus.retry_safe`, and a static call-graph check proves nothing reachable from a
retry can touch the filesystem, network or Git.
**Why.** A generic "retry this callback" helper eventually wraps something with a side
effect, and then a database hiccup runs a command twice. We made that impossible to
write instead of relying on reviewers to catch it.
**Where.** `src/voscus/retry_safe/`, `scripts/retry_call_graph.py`.

---

## 3. Authority

### D10. Single-use capabilities the caller can never hold
**Decision.** Permission to execute is a capability minted by the server from
persisted state, bound to the decision, the approval and the policy digest, and
consumed atomically with the execution claim. No public `authorize()` and no
`capability=` parameter exist.
**Why.** An earlier version let a facade call `authorize(approver=...)`, so an agent
could approve itself. Removing the API, rather than validating its input, closed the
whole class of bug. Binding to the policy digest means an approval granted under one
policy can't be spent after the policy changes.
**Where.** `src/voscus/capabilities.py`, `src/voscus/policy_binding.py`,
migration `030_single_use_execution_authorization.sql`.

### D11. Named operators; a shared admin key can't authorize work
**Decision.** Approvals come from individually named operator credentials. The legacy
shared admin key still works for administration but is recorded as
`shared:legacy-admin` and can't authorize an execution.
**Why.** "Who approved this?" has to have a real answer in an audit.
**Where.** `src/voscus/approvals/authorization.py`, `VOSCUS_OPERATOR_KEYS`.

### D12. The agent holds no credentials and has no direct path out
**Decision.** In the production topology the agent container has only the SDK: no
workspace mount, no Git binary, no GitHub token, no provider network. It reaches
only an nginx route allowlist in front of Voscus. Workspace, Git transport and GitHub
authority run as separate roles.
**Why.** Policy only matters if the agent can't go around it. Credential isolation is
guaranteed by construction; network blocking additionally needs deployment controls,
and we say so explicitly rather than claim it.
**Cost.** Real deployment complexity. Local `docker compose up` is deliberately
labelled *nonconforming*.
**Where.** `Dockerfile.agent`, `docker-compose.containment.yml`,
`containment/nginx.conf`, `docs/phase1-enforcement-contract.md`.

### D13. Narrow, typed action surfaces
**Decision.** The shell is argv-only (`shell=False`; `bash -c` and `python -c` blocked;
executables trusted by canonical path and hash; refuses to run as root). Guarded Git
exposes only commit and push. The GitHub gateway exposes exactly seven typed
operations.
**Why.** Every extra verb is attack surface. It's easier to prove a small closed set
safe than to filter an open one.
**Cost.** Agents can't do some legitimate things through Voscus yet; other Git
commands are blocked rather than governed.
**Where.** `src/voscus/guarded_shell/`, `src/voscus/guarded_git/`,
`src/voscus/github_gateway/`, `config/phase1_action_surface.yaml`.

---

## 4. Data

### D14. SQLite and a single worker
**Decision.** One SQLite database in WAL mode, served by exactly one gunicorn worker.
The config refuses to boot with more.
**Why.** Correctness first. One writer makes transactions, the audit chain and
in-process policy reloads simple to reason about, and it's enough for a team-sized
deployment.
**Cost.** No horizontal scaling, and running threaded workers fails closed (503s).
Scaling needs a multi-process database and coordinated policy distribution; that's a
known future migration, not something to bolt on.
**Where.** `gunicorn.conf.py`, `src/voscus/db/store.py`.

### D15. A tamper-evident audit log
**Decision.** Every governed event is appended to `audit_log` with a hash of the
previous entry (protocol v2), in the same transaction as the state change. Database
triggers refuse `UPDATE` and `DELETE`.
**Why.** The audit trail is the product for a regulated buyer. It has to be complete
(same transaction) and provably unaltered (hash chain).
**Where.** `src/voscus/db/audit_hash.py`, migrations `002`, `005`, `016`;
`python -m voscus audit log --verify`.

### D16. Forward-only migrations with declared atomic modes
**Decision.** Migrations are never edited once shipped. Each declares
`-- voscus:atomic` or `-- voscus:atomic:rebuild`; the runner takes a cross-process lock
and rolls a whole file back on any error.
**Why.** SQLite can't alter a CHECK constraint, so vocabulary changes need table
rebuilds, and a half-applied rebuild of the audit table would be a disaster.
**Lesson.** The `escalations` table had to be rebuilt twice (007, 018) to widen its
status CHECK. For growing vocabularies, a lookup table is better.
**Where.** `src/voscus/db/migration_runner.py`, `src/voscus/db/migrations/`.

### D17. Six-layer provenance
**Decision.** Every action sits in one chain under a project:
Session → Run → Action → Decision → Approval → Execution.
**Why.** "What caused this change?" needs a single traversal, from the agent session
down to the exact execution and its outcome.
**Linkage without a success event.** I'd first planned an `action_linked` audit event
so the Run link would live in the hash chain. We went the other way: linkage is
write-once and trigger-enforced (migration 033), and all three creation paths commit
persist + audit + link in one transaction, proven by a fault-injection test. A
success event would only duplicate state the row already holds. Refused links are
audited (`hierarchy_link_rejected`) after the rollback, since that row is their only
trace. Details in `docs/phase2-scope.md` §5.4.
**Where.** `docs/domain-model.md`, `benchmarks/provenance_reconstruction.py`.

### D18. Boundaries over DRY
**Decision.** The server never imports `voscus_sdk`, even where that means duplicating
small things (the UUIDv7 generator exists in both).
**Why.** The SDK ships to untrusted agent processes and the server is the trust
boundary. A shared helper would couple their release cycles and blur which side owns
what. A few duplicated lines are cheaper.
**Where.** `src/voscus/domain_model/common.py` (comment on the duplicate).

---

## 5. How we build it

### D19. A change is done when a test fails without it
**Decision.** Fixes land with a test that fails before and passes after. Risky areas get
adversarial matrices instead of single examples: 45 cells for guarded mutations
(replay, concurrency, conflicts, takeover, ambiguity) and 28 for GitHub crash windows
(7 operations × 4 crash points, including real process death).
**Lesson.** Fakes must not be more generous than the real system. Our fake GitHub once
returned changed `files` from the list-commits endpoint; real GitHub only returns them
from the single-commit endpoint. Recovery passed every test and would have failed in
production every time. There's now a test that pins the fake to GitHub's real shapes.
**Where.** `tests/test_mutation_adversarial_matrix.py`,
`tests/test_github_crash_window_contract.py`.

### D20. Only claim what's proven
**Decision.** The enforcement contract lists external gates (branch protection, image
signing, cloud admission control) as **not complete** rather than implying them. The
local deployment profile can never report `deployment_verified: true`. Benchmarks are
labelled as local measurements.
**Why.** A security product that overclaims is worse than one that's honest about its
edges, and it's what a careful buyer or auditor checks first.
**Where.** `docs/phase1-enforcement-contract.md`, README "Results".

---

## 6. Work I drove

### D21. Credential scanner boundary bug
**Problem.** My benchmark caught 2,994 of 3,000 planted secrets. The misses were all
Google API keys ending in `-`: the pattern ended in `\b`, which needs a word character
before the boundary, and `-` isn't one. The same pattern also matched the first 35
characters of longer random tokens.
**Decision.** I replaced the trailing `\b` with a negative lookahead for the key
alphabet, and added tests for both cases, three of which fail on the old pattern.
Detection went to 3,000 / 3,000 with zero false positives.
**Where.** `src/voscus/observers/content_scan.py`, `tests/test_observer_unit.py`.

### D22. Benchmarks that can fail
**Decision.** I measured our claims against the real server and SDK, not mocks:
- the replay harness injects faults at the HTTP transport (lost responses after the
  server finished, connect timeouts, 503s) and counts executor dispatches on the
  server side, so "ran twice" is observed directly, not inferred from responses;
- the provenance harness keeps its own ground truth, then rebuilds workflows from the
  database alone and compares layer by layer.
**Why.** A benchmark that can't fail proves nothing. Each harness has a negative-control
test that breaks the property on purpose (a doubled dispatch, a flipped approval, a
missing action) and asserts the harness catches it.
**Result.** 12,668 requests with 5,668 injected failures, 0 of 1,000 actions run twice;
p95 7.1 ms over 10,000 evaluations.
**Where.** `benchmarks/`, `tests/test_benchmarks.py`.

### D23. Guardrails for the AI agents that work on this repo
**Decision.** Repository-level guardrails for coding agents (`.claude/`):
- a PreToolUse hook that **denies** what's never acceptable (force push,
  `--no-verify`, editing a shipped migration, reading secret files) and **asks** for
  what is sometimes right (full test suite, pushing to master, changing policies, CI
  or containment). Everything else falls through;
- a post-edit hook that lints only the edited file and stays silent when it's clean;
- three agents tiered by cost: a cheap model runs tests in proportion to the
  change (direct tests for a local change, every dependent test file for shared code
  like the DB layer or engine, the full suite only for global changes or when CI
  can't cover a merge), a mid-tier model reviews just that change against our
  invariants, the strongest model does adversarial security review only when
  authority-boundary paths change. I first capped tests at five files and backed off:
  158 test files import `db/store.py`, and five of them can't prove a change to it;
- a short `CLAUDE.md` with the invariants, plus skills (`finish`, `add-migration`) that
  load only when needed.
**Why.** It's the same idea as Voscus itself: decide before acting, and keep humans in
the loop where judgment matters. Deny vs ask follows D2. The developer hook fails
*open* on its own bugs (unlike Voscus), because CI is the hard gate and a broken
convenience hook shouldn't block all work.
**Where.** `.claude/`, `CLAUDE.md`, `tests/test_claude_hooks.py`.

### D24. Next: Claude Code integration, two modes
**Decision.** The next feature is a Claude Code PreToolUse adapter that runs the
engine locally with no server. In that **hook mode** Claude Code still executes the
action itself, so we get policy, approvals and audit, but not exactly-once or
credential isolation. **Gateway mode** (D5, D12) stays the full-guarantee option.
**Why.** Adoption first. Nobody can use a control plane that requires rewriting their
agent. Hook mode gets Voscus onto a real developer's machine in one command, and the
gap between the two modes is a natural free-to-paid line.

---

## What we'd revisit

- **SQLite → Postgres** once one team outgrows a single writer (D14).
- **Lookup tables instead of CHECK vocabularies** for anything that will grow (D16).
- **Correlation trailers in PR bodies and merge commits** to make two more GitHub
  operations automatically recoverable (D7).
