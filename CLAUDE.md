# Voscus

Pre-execution control plane for AI coding agents: every file, shell, Git and GitHub
action is evaluated **before** it runs (ALLOW / WARN / ESCALATE / BLOCK), approvals
are single-use, and every outcome lands in a hash-chained audit log.
Python 3.12 (CI), Flask, SQLite (WAL), single gunicorn worker by design.

## Token budget (read this first)

- **Test in proportion to the change.** Tier 1: a local change runs its direct test
  files. Tier 2: a change to shared code (db, engine, domain model, config, errors,
  a public signature) runs every test file that imports it. Tier 3: the full suite
  (~4,500 tests) only when the change is global, CI can't cover it before a merge,
  or I ask. CI runs everything on every push, so don't repeat it after a fix. The
  hook asks before a full-suite or directory run.
- Verify with the `test-runner` agent and review with `code-reviewer` (plus
  `security-reviewer` for authority-boundary paths), passing them the changed file
  list. Use the `/finish` skill to finish work.
- Explore with `Grep` / `Glob` and read line ranges. Do not read whole large files:
  `docs/audits/*.md` (thousands of lines), `docs/domain-model.md`,
  `docs/archive/phase2-spec-snapshot.md`.
- For a subsystem, read its doc in `docs/` before its code (table below).
- Don't re-verify what is already established in the conversation. Don't narrate.

## Commands

```
python -m pytest tests/test_<module>.py -q        # one change's direct tests (pythonpath=src)
python -m pylint src/voscus/<pkg>/<module>.py      # changed files only; CI enforces 10.00/10 on src/
python -m voscus evaluate --action-json examples/action.json
```

Windows: `scripts\test.cmd`. Running as root breaks 6 tests in
`tests/test_production_workflow_live.py` (`privilege_denied`, guarded shell refuses
root by design) — environmental, not a regression.

## Map

| Area | Code | Doc |
|---|---|---|
| Decision engine (policy, risk, blast radius, floors) | `src/voscus/engine/` | `docs/decision_engine.md` |
| Persistence, audit chain, ledger, migrations | `src/voscus/db/` | `docs/database.md` |
| Guarded filesystem / shell / git | `src/voscus/guarded_*/` | `docs/guarded-*.md` |
| Agent runtime (evaluate → persist → execute) | `src/voscus/agent_runtime/` | `docs/agent-runtime.md` |
| Approvals | `src/voscus/approvals/`, `routes/approvals.py` | `docs/approvals.md` |
| GitHub gateway + recovery | `src/voscus/github_gateway/`, `reconcile.py` | `docs/github-gateway.md` |
| Content observers (secrets, diffs) | `src/voscus/observers/` | `docs/trusted-observers.md` |
| HTTP API / CLI / SDK | `routes/`, `cli.py`, `src/voscus_sdk/` | `docs/api.md`, `docs/cli.md` |
| Enforcement boundary (containment) | `containment/`, compose files | `docs/phase1-enforcement-contract.md` |
| Why things are the way they are | — | `DESIGN_DECISIONS.md` |

## Non-negotiables

1. **Decide before acting.** A decision is persisted before any side effect. No
   code path executes without a persisted ALLOW/WARN or a consumed approval.
2. **Fail closed.** Errors, missing config, unverifiable state and outages deny or
   escalate; they never allow. Ambiguous outcomes become `unknown`, never retried
   blindly and never guessed.
3. **Exactly once.** Every mutation takes a caller idempotency key, claims the
   operation ledger before preflight, and replays or conflicts on reuse. Terminal
   writes are fenced by lease tokens.
4. **No caller-held authority.** Capabilities are minted server-side, single-use,
   bound to decision + approval + policy digest. Never accept one as a parameter.
5. **Facts vs policy.** Connectors/observers report facts
   (`facts_source=connector_observed`); only the policy engine decides. Never trust
   a caller's claim (e.g. its own `--force` flag) over an observed fact.
6. **No secret values anywhere** — logs, audit metadata, exceptions, responses,
   rows. Digests, type names and counts only.
7. **Audit everything governed**, in the same transaction as the state change, via
   `append_audit_event`. New event types: see the `add-migration` skill.
8. **Migrations are forward-only.** Never edit a shipped one (hook-enforced).
9. **Boundaries:** `engine` imports nothing from `db`/`routes`; server code never
   imports `voscus_sdk`; provider network calls only via `voscus.transport`;
   DB retries only via `voscus.retry_safe`; transactions via
   `owned_transaction` / `unit_of_work`.
10. **Single worker** (`gunicorn.conf.py` refuses more). Don't add in-process state
    that assumes otherwise without discussing it.

## Code standards

- Small functions, one responsibility; frozen dataclasses for values; type hints on
  every public function; `str` enums for vocabularies.
- Search for an existing helper before writing one. No speculative abstractions.
- Errors: typed exceptions from the package's `errors.py`, stable error codes,
  no secrets in messages.
- pylint suppressions are inline, specific, with a one-line reason
  (`# pylint: disable=<name>  # reason`). Never disable a check file-wide in `src/`.
- Docstrings say *why* and the contract, not what the next line does.

## Tests

- A change is done when a test **fails without it**. Add the negative case for
  every new guard.
- Never weaken, skip, xfail or delete a test to get green. Golden decision changes
  are deliberate: see `docs/testing.md`.
- Fakes must not be more generous than the real system (a fake GitHub once returned
  `files` from list-commits; the real API does not).
- Markers: `integration`, `docker`, `performance` (excluded by default).

## Git

- Work on a branch (`feat/`, `fix/`, `docs/`, `test/`). Never push to `master`
  without my explicit go-ahead; never force-push; never `--no-verify`.
- Conventional commits; body explains why. One logical change per commit.
- Don't edit `policies/`, `config/phase1_*`, `.github/workflows/`, `containment/`
  or Dockerfiles without telling me why first (hook will ask).
