# Voscus: next plans

Working plan for what we build next, in the order we build it. Each plan says what
exists today, what's missing, the design, the exact files, how it's tested and
when it counts as done. Boxes get checked as work lands; anything that changes
direction gets a dated note instead of a silent edit.

## How work flows

```
claude/dreamy-franklin-4e1i7a (dev)  ──PR──▶  staging  ──PR (CI gate)──▶  master
```

- Each plan is built on the dev branch and lands on `staging` through a PR.
- When a plan is complete and green, a `staging → master` PR is opened. That PR
  runs the full CI (`lint-test-build`, `docker-containment`), which is the real
  merge gate.
- CI only triggers for `main`/`master` today. Adding `staging` to
  `.github/workflows/ci.yml` needs our explicit OK (workflow edits are gated), so
  until then the test-runner runs tier 3 (full suite) before any staging → master
  promotion that CI hasn't covered.
- Testing follows the tiers in `.claude/agents/test-runner.md`: direct tests for a
  local change, every dependent test file for shared code, the full suite only when
  the change is global.

## Status

| # | Plan | Status |
|---|---|---|
| 0 | Dev setup: guardrails, agents, staging branch | in progress |
| 1 | Docs truth pass (provenance gap, roadmap) | done, on staging |
| 2 | Claude Code integration (`voscus hook`, `voscus init`) | not started |
| 3 | Fix the stale demos | not started |
| 4 | Lineage read surface (timeline route, CLI) | not started |
| 5 | Approval inbox | not started |
| 6 | Benchmarks in CI | blocked on our OK for a workflow edit |
| 7 | 5,000-workflow provenance result | not started |

---

## 0. Dev setup

**Why.** Every session, mine or anyone's, should follow the same rules and spend
tokens in proportion to the change.

- [x] `CLAUDE.md`, hooks (`pre_tool_use.py`, `post_edit_lint.py`), agents
      (`test-runner`, `code-reviewer`, `security-reviewer`), skills (`finish`,
      `add-migration`), `DESIGN_DECISIONS.md`.
- [x] Tiered testing instead of a fixed five-file cap.
- [x] Keep `.claude/` tracked (master had started ignoring it), only
      `.claude/settings.local.json` stays personal.
- [x] PR #18 opened against master.
- [ ] PR #18 green on CI and merged.
- [ ] `staging` branch created from master.
- [ ] (Needs our OK) `staging` added to the CI triggers.

**Done when** master carries the setup and `staging` exists.

---

## 1. Docs truth pass

**What's wrong today.** The README roadmap item 3 ("Session/Run in the audit
snapshot") and `DESIGN_DECISIONS.md` D17 still describe an `action_linked` audit
event as a to-do. Master has since shipped a different, better answer
(`docs/phase2-scope.md` §5.4):
- linkage is write-once and trigger-enforced (migration 033);
- it's committed in the same `immediate_transaction` as `action_recorded`, proven
  by a fault-injection test;
- refusals are audited as `hierarchy_link_rejected`;
- there is deliberately no success event, because it would duplicate state rather
  than add history.

So the "gap" is closed by design, and our docs contradict the spec.

**Changes**
- [x] README "Results §3": explain that the Run link comes from the write-once
      `actions` row committed atomically with the audit event, not a gap.
- [x] README roadmap: replace item 3 with what actually remains (timeline route and
      CLI, plan 4).
- [x] D17: replace "Known gap" with the shipped decision and why a success event
      would be redundant; remove the `action_linked` line from "What we'd revisit".
- [x] Check every path the README and design doc cite still exists (master moved
      `reports/` to `docs/audits/` and the Phase 2 spec to `docs/archive/`).

**Tests.** Docs only; no test tier. **Done when** no doc promises an event the spec
rejects.

---

## 2. Claude Code integration

**Why this is first among features.** It turns Voscus from "a server you integrate
against" into something a developer can install in a minute and feel on the first
`rm -rf` or leaked key. It's the shortest path to real users.

### What exists
- `voscus evaluate --action-json` already evaluates one action locally, in-process,
  with the bundled or a chosen policy (`src/voscus/cli.py`, `_cmd_evaluate`).
- Shell preflight: `guarded_shell.preflight.assess` →
  `guarded_shell.normalizer.build_action_and_observation` turns an argv into a
  canonical Action plus observed facts.
- File preflight: `guarded_files.preflight.assess` →
  `guarded_files.normalizer.build_action_and_observation`.
- Content facts: `observers.service.TrustedObserverService.inspect_file_write`
  scans the exact bytes a write would persist (secrets, sensitive paths, size).
- Policies: `policies/shell.yaml`, `filesystem.yaml`, `git.yaml`.

### What's missing
A PreToolUse adapter that speaks Claude Code's hook protocol, an installer, and a
policy tuned for coding agents.

### Design

**`voscus hook claude-code`** reads one PreToolUse event on stdin:
`{session_id, cwd, hook_event_name, tool_name, tool_input}`.

Tool mapping:

| Claude Code tool | Voscus path | Facts |
|---|---|---|
| `Write` | guarded files preflight on `file_path` | observer scan of `content` |
| `Edit` / `MultiEdit` | same | observer scan of the proposed file: current bytes with the replacement applied; if `old_string` isn't found, scan `new_string` alone |
| `NotebookEdit` | same | scan of `new_source` |
| `Bash` | guarded shell preflight per simple command | shell analysis per segment |
| `Read` / `Grep` / `Glob` | `data_access` on the path | sensitive-path classification only (`.env`, keys) |
| anything else (`WebFetch`, `mcp__*`) | not governed in v1 | no output: Claude Code's own permissions apply |

Bash handling, the part that needs the most care:
1. Split the command with a small tokenizer on `&&`, `||`, `;`, `|` and newlines
   into simple commands, then `shlex.split` each one.
2. Each simple command goes through the shell preflight. Redirections (`>`,
   `>>`) become an extra file-write assessment of the target path with unknown
   content.
3. Anything we can't analyse honestly escalates rather than guessing:
   `$(...)`, backticks, `eval`, here-docs, process substitution and `bash -c`.
4. The worst decision across segments wins.

Decision mapping:

| Voscus | Hook output | Why |
|---|---|---|
| ALLOW | no decision (exit 0, empty) | never widen Claude Code's own permissions |
| WARN | no decision, `systemMessage` with the reason | the user sees it, work continues |
| ESCALATE | `permissionDecision: "ask"` with the reason and rules | Claude Code's own prompt becomes the approval |
| BLOCK | `permissionDecision: "deny"` with the reason | Claude sees why and adjusts |

**Fail closed.** Claude Code treats a hook crash (non-zero exit other than 2) as a
non-blocking error and runs the tool, which would be fail-open. So the entry point
catches everything:
- malformed input, a policy that won't load, or an engine error → `ask` with
  "Voscus could not evaluate this action";
- if even that fails → exit 2, which blocks the tool.

No secret values in any output: only rule ids, type names and digests.

**Audit.** Decide before acting still applies locally. Each evaluation is persisted
with its audit event in `.voscus/voscus.db` (SQLite, same schema and migrations as
the server) before the hook answers. `voscus audit log --db .voscus/voscus.db`
reads it back. If the DB can't be written, the hook answers `ask` (fail closed).
- [ ] First step: confirm `db.service` persist_evaluation works standalone without
      the Flask app. If it doesn't, v1 persists through a thin local recorder that
      uses `append_audit_event` and the same hash chain.

**`voscus init claude-code`**
- Merges a PreToolUse hook entry into `.claude/settings.json` (creating it if
  absent), never overwriting other hooks.
- Creates `.voscus/` and adds it to `.gitignore`.
- Is idempotent and supports `--dry-run`, which prints the diff.

**Policy pack.** A new `policies/claude_code.yaml`. It's a new file, not an edit to
the existing policies, but it's product policy, so we review it together.
- BLOCK: credential content in writes; writes into `.git/` or `.voscus/`; recursive
  delete outside the workspace; `curl|wget ... | sh`.
- ESCALATE: reads of `.env` and key files; `git push --force`; `git reset --hard`;
  writes outside the workspace; unanalysable shell.
- WARN: package installs; writes to CI config and lockfiles.
- ALLOW: everything else inside the workspace.

### Files
- `src/voscus/integrations/claude_code/`:
  - `protocol.py`: parse and emit the hook JSON, as frozen dataclasses;
  - `mapping.py`: tool → actions;
  - `bash_split.py`: segmenting the shell string;
  - `hook.py`: orchestration and fail-closed wrapper;
  - `installer.py`: `init`.
- `src/voscus/cli.py`: `hook` and `init` subcommands.
- `policies/claude_code.yaml`, `docs/claude-code.md`, and README Quick start.

### Tests (tier 2: touches the CLI and the shared preflight paths)
- `tests/test_claude_code_protocol.py`: parsing; unknown fields ignored; malformed →
  ask.
- `tests/test_claude_code_bash_split.py`: operators, quoting, unanalysable
  constructs → escalate.
- `tests/test_claude_code_hook.py`: a decision table of about 40 realistic tool
  calls → expected output. Negative cases:
  - a secret in a Write → deny;
  - `.env` read → ask;
  - engine raises → ask;
  - policy missing → ask, never empty;
  - DB unwritable → ask.
- `tests/test_claude_code_installer.py`: merge preserves existing hooks;
  idempotent; dry-run writes nothing.
- Latency: p95 under 150 ms per hook call on the decision table (measured, written
  in the doc).

### Steps
- [ ] 2a. Protocol + mapping for Write/Edit/Read with the decision table tests.
- [ ] 2b. Bash splitter and shell mapping.
- [ ] 2c. Local persistence + audit.
- [ ] 2d. Policy pack.
- [ ] 2e. `voscus init claude-code`.
- [ ] 2f. Docs and README Quick start; latency measured.
- [ ] 2g. Dogfood: run it on this repo for a day next to our own hooks.

**Done when** `pip install voscus-cli && voscus init claude-code` gates a fresh
Claude Code session, every row of the decision table passes, and no failure mode
lets a tool run silently.

---

## 3. Fix the stale demos

**What's wrong.** `examples/approval_demo.py` and `examples/execution_workflow_demo.py`
predate named operators, single-use capabilities and the Phase 2 hierarchy rules,
so they no longer run end to end.

- [ ] Run each demo and record the exact failure.
- [ ] Update to the current contract: named operator key (`VOSCUS_OPERATOR_KEYS`), a
      complete Session + Run hierarchy, approval through the operator client.
- [ ] Add `tests/test_examples_smoke.py` that runs each demo's `main()` against a
      temp DB, so they can't rot silently again.
- [ ] README "Demos" lists only demos that run.

**Tests.** Tier 1 (the new smoke test). **Done when** every demo in the README runs
clean on a fresh checkout.

---

## 4. Lineage read surface

**What exists** (more than the archived spec says):
- routes: `GET /sessions`, `/runs`, `/actions`, `/sessions/{id}/runs`, explicit
  `complete`/`cancel`;
- `action_relationships` (migrations 035/036).

**What's missing**
- `GET /sessions/{id}/timeline`: one ordered view of a session.
- Operator CLI read commands. Today the CLI only has `approvals`, `audit` and
  `executions`.

### Design
- Timeline = the session's runs, actions, decisions, approvals and executions,
  merged and ordered by `created_at` then a stable tiebreak (rowid). Each entry is
  `{kind, id, at, summary, parent_ids}`.
- Paginated with an opaque cursor; read-only, so no idempotency key.
- Built from the existing projection layer (`src/voscus/projection/`), not new
  SQL in the route.
- Auth matches `GET /sessions/{id}`: the owning agent or an operator, with
  non-disclosing 404 otherwise. No secret values: content appears as digests, as
  in the audit log.
- CLI: `voscus sessions list|show|timeline`, `voscus runs list`,
  `voscus projects list`, following the `approvals` subcommand structure and its
  operator auth.
- The containment nginx allowlist must expose the new route. That's a
  `containment/` edit, so we discuss it first.

### Tests (tier 2: routes + projection)
- Ordering and tiebreak; pagination round-trip.
- Cross-project access → 404.
- An unknown session → 404.
- A session with an escalated-then-rejected action shows no execution.
- A query plan test using existing indexes (precedent:
  `tests/test_session_summary_query_plans.py`).

- [ ] 4a. Projection + route + tests.
- [ ] 4b. CLI commands + tests.
- [ ] 4c. `docs/api.md`, `docs/cli.md`.
- [ ] 4d. (Our OK) nginx allowlist entry.

**Done when** `voscus sessions timeline <id>` tells the whole story of a session in
order, and the benchmark's reconstruction can use the route instead of raw SQL.

---

## 5. Approval inbox

**Why.** Escalations only help if someone sees them quickly. Today that means
`voscus approvals list` or the API.

Staged so each step is useful on its own and the risky part comes last:
1. **CLI inbox.**
   - `voscus approvals show <id>` prints the full context an approver needs: action,
     triggered rules, risk and blast radius, content digests and observer findings
     (from `approvals/detail.py`).
   - `voscus approvals watch` polls and rings the terminal bell on new ones.
2. **Notifications.** An outbound webhook (Slack-compatible JSON) on
   `escalation_created`, via `voscus.transport` to an allowlisted host.
   - Notification only: approving still happens through an authenticated operator
     path.
   - The payload has ids, rule names and a link, no content.
3. **Web inbox.** A small operator page.
   - Needs real operator login (not a pasted API key), CSRF protection and a nginx
     route. It's the largest auth surface, so it's last and gets a
     `security-reviewer` pass.

With plan 2 shipped, local Claude Code users already get approval through Claude
Code's own prompt; this plan is for server mode and teams.

- [ ] 5a. `approvals show` / `watch` + tests.
- [ ] 5b. Webhook notifier + tests (fake transport no more generous than the real
      one).
- [ ] 5c. Web inbox design written up before any code.

---

## 6. Benchmarks in CI

**Why.** The resume and README numbers should be re-measured, not remembered.

**Design.** A `benchmarks` job, on `workflow_dispatch`, weekly schedule and pushes to
master:
- runs `replay_harness --actions 200` and `provenance_reconstruction --workflows 200`;
- uploads both JSON summaries as artifacts;
- fails if either reports `passed: false`.

It's small enough to run in a few minutes and still exercises every fault type and
outcome kind.

- [ ] Our OK to edit `.github/workflows/` (gated, and the auto-mode classifier
      refused it once).
- [ ] Job added; first run's artifacts linked from the README.

---

## 7. 5,000-workflow provenance result

The README promises this number "once that run is captured".

- [ ] Run `PYTHONPATH=src:. python3 -m benchmarks.provenance_reconstruction --workflows 5000`
      in the background; record wall time, reconstructed/total, and any mismatches.
- [ ] README §3 and the resume line updated with the measured result, or with the
      largest size that ran if 5,000 is too slow (and why).
