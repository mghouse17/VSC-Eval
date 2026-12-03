# Testing Guide

## Running the suite

From the repository root:

```powershell
# Full suite with coverage (CI runs the same; coverage floor is 80%, actual ~97%)
pytest --cov=src/

# Enforce the coverage gate explicitly
pytest tests/ --cov=src --cov-report=term-missing --cov-fail-under=80

# Windows convenience runner (creates/reuses .venv, installs dev deps)
.\scripts\test.cmd

# Only the cross-system integration suite (Task 4.6)
pytest -m integration -q

# One integration module
pytest tests/test_integration_golden_decisions.py -q

# Lint gate (must score 10.00/10)
pylint src/

# Performance budgets (excluded from the default run — see below)
pytest -m performance -q

# All local gates in one step (lint -> tests+coverage -> performance)
.\scripts\quality.cmd
```

`--strict-markers` is enabled: any new marker must be registered in
`pyproject.toml` under `[tool.pytest.ini_options] markers` or collection fails.

## Markers

| Marker        | Meaning                                                                                          |
| ------------- | ------------------------------------------------------------------------------------------------ |
| `docker`      | Requires a reachable local Docker daemon (skips automatically otherwise). Task 4.5 scope.        |
| `integration` | Cross-system integration tests: webhook bytes → policy → persistence → escalation → audit → CLI. Fully in-process — no Docker, no network, no sleeps. |
| `performance` | Performance-budget tests (`tests/test_performance.py`). **Excluded from the default run** via the `-m "not performance"` default in `addopts`; run them with `pytest -m performance`. |

## Lint gate

`pylint src/` must score **10.00/10** — the CI `lint-test-build` job runs it and
`[tool.pylint.main] fail-under = 10.0` fails the build below that. Tests are not
linted in CI.

Suppressions are **targeted and justified**: an inline
`# pylint: disable=<name>` with a one-line reason at the specific site (the repo
convention — e.g. deliberate fail-closed `broad-except` catches, or data-record
`too-many-instance-attributes`). The only project-level disable is
`duplicate-code` (R0801): after deduplicating the genuinely shared code (the
engine-error tuple and delivery-id validation), the remaining hits are
deliberate per-boundary boilerplate that R0801 cannot suppress per-block.

## Query budgets

Distinct from the timing budgets below, and **not** excluded from the default
run: these are deterministic assertions about how many SQL statements a read
issues, so they carry no timing noise and belong in the ordinary suite.

`tests/query_count_support.py` traces statements via `sqlite3`'s
`set_trace_callback`, filtering transaction bookkeeping (`BEGIN`, `COMMIT`,
`PRAGMA`) so a change to where a transaction boundary sits does not fail a test
about fan-out.

**The assertion is invariance, not a number.** `assert count == 4` fails on every
harmless refactor while still passing if the count grows linearly for some other
reason. What encodes the guarantee is that a one-item page and a fifty-item page
cost the same:

| Read | Guarantee |
|---|---|
| `GET /projects` | fixed statements per page |
| `GET /sessions`, `GET /runs`, `GET /sessions/{id}/runs` | fixed; `last_activity_at` is derived in batch |
| `GET /actions`, `GET /projects/{id}/actions` | fixed, including Decision and `PARENT_OF` enrichment |
| `last_activity_for(...)` | two statements for any number of scopes |
| `ProjectOperatorReads.project_keys_for(...)` | one statement |
| `GET /recovery/operations` | **narrower claim** — the ledger is scanned once per ledger, not once per row. Per-row link validation is still per-row and is recorded as outstanding |

Read paths are also asserted to **write nothing**: no `INSERT`, no `UPDATE`, and
no growth in `audit_log`. That is a regression guard with a specific history —
`GET /approvals` used to expire due approvals by writing to them on every call.

## Performance tests

`tests/test_performance.py` measures three hot paths against fixed budgets. They
are **release-gate / local checks, not ordinary correctness tests**, and are
excluded from the default suite so shared-runner timing noise never fails a
normal run. Run them explicitly with `pytest -m performance -q`.

| Path / component      | Budget       | Statistic |
| --------------------- | ------------ | --------- |
| `POST /evaluate`      | < 100 ms     | p95       |
| policy evaluation     | < 10 ms      | median    |
| risk scoring          | < 5 ms       | median    |

Method: all setup (app/client construction, policy loading, action building)
happens **outside** the timed function; timing uses `time.perf_counter` with a
5-iteration warmup and 50 measured iterations. Budgets are asserted on
median/p95 (never max) to absorb noise, and each test prints its measured value.
On current developer hardware there is 100×+ headroom (e.g. `/evaluate` p95
≈ 1 ms). If CI hardware proves too variable, the documented escalation is to
drop `-m performance` from the CI step — the default run already excludes it.

## Test layout

Tests live flat in `tests/` (no subpackages). Unit and route suites are named
by component (`test_policy_engine.py`, `test_decisions_route.py`, …). The
integration suite is the four `tests/test_integration_*.py` modules plus
shared helpers in `tests/integration_support.py`:

| Module                                 | Subject                                                                    |
| -------------------------------------- | -------------------------------------------------------------------------- |
| `test_integration_golden_decisions.py` | Golden product outcomes for both policy tiers (see below)                   |
| `test_integration_github_pipeline.py`  | Full pipeline linkage, auth failures, preview vs persistent, trust boundary |
| `test_integration_cli_flows.py`        | `voscus evaluate` / `approvals list` / `approve` / `audit log` end to end   |
| `test_integration_audit_flows.py`      | Audit listing, filters, ordering, chain verification, controlled tamper     |

Integration tests are isolated: a marker-gated autouse fixture in
`tests/conftest.py` strips all ambient `VOSCUS_*` environment variables, every
test uses its own `tmp_path` SQLite database (file-backed where the CLI must
open it; `:memory:` for HTTP-route tests), and each test sets only the
configuration it needs. No test depends on execution order.

## How the GitHub pipeline is tested

The HTTP webhook route (`POST /webhooks/github`) is covered end-to-end by
`tests/test_webhooks_github_route.py` (real HMAC verification → engine →
persistence). The cross-system integration suite exercises the same underlying
authenticated pipeline as an in-process composition of real components
(`tests/integration_support.py::process_github_event`):

```text
raw signed bytes
→ GitHubWebhookVerifier.verify()           (real HMAC-SHA256)
→ GitHubConnector.normalize_event()        (one Action + ConnectorObservation)
→ evaluate_action(observation=..., facts_source="connector_observed")
→ DatabaseService.persist_evaluation()     (action, decision, escalation, audit)
```

A single normalization produces the one `Action` that flows through both
evaluation and persistence — the persisted rows describe exactly the action
that was evaluated. Nothing in the pipeline is mocked. When a webhook route is
added, these tests remain valid; route-level tests should then be added on top.

## Golden decision cases

### Decision vocabulary

Canonical decisions are `ALLOW`, `WARN`, `ESCALATE`, `BLOCK`.
The legacy `REQUIRE_APPROVAL` name (a since-removed enum alias) must not appear
in tests, API responses, CLI output, or fixtures — the integration suite asserts
its absence, and the audit read-path rejects the string as corruption.

### BLOCK vs ESCALATE approval behavior

These decisions have different persistence semantics, pinned by the suite:

- **BLOCK** — action, decision, and audit events are persisted; **no pending
  approval is created**. A block is final; there is nothing to approve.
- **ESCALATE** — action, decision, and audit events are persisted **and one
  pending escalation row is created** (`status="pending"`, `role="admin"` —
  there is no `escalate_to` policy key). Human resolution updates the
  escalation and appends an `escalation_resolved` audit event; the original
  engine decision row remains `ESCALATE` forever.

### Tier A — shipped production policy (`policies/default.yaml`)

Pinned through the real `POST /decisions` route. An intentional edit to the
default policy must fail these tests.

| Scenario                             | Decision | Rule                               | Approval |
| ------------------------------------ | -------- | ---------------------------------- | -------- |
| Global-scope permission grant        | BLOCK    | `block-global-permission-grant`    | no       |
| Production config change             | ESCALATE | `approval-production-config-change`| pending  |
| Local code write                     | WARN     | `warn-local-code-write`            | no       |
| Repository code write (reversible)   | ALLOW    | —                                  | no       |

### Tier B — integration policy (`tests/fixtures/policies/integration_github.yaml`)

Pinned through the full GitHub pipeline composition.

| Scenario                                    | Decision | Rule                       | Approval |
| ------------------------------------------- | -------- | -------------------------- | -------- |
| Push with secret-like **payload metadata**  | BLOCK    | `never_expose_secrets`     | no       |
| Push touching `src/auth/`                   | ESCALATE | `auth_code_requires_review`| pending  |
| Push touching `src/utils/` + `README.md`    | ALLOW    | —                          | no       |

> **Scope of the secret golden.** GitHub push webhooks expose changed file
> paths and commit metadata, not file contents. These integration tests prove
> current payload-string policy enforcement (the secret-like value rides in a
> changed-file path matched by `payload_contains_regex`). They do **not**
> prove repository diff/content scanning — that requires a future connector
> enrichment task that fetches changed file contents (or a verified connector
> observation carrying content).

### Risk assertions: product contracts vs scoring-regression pins

In every Tier-B golden the **policy rule** forces the decision — risk stays
below every threshold. Product tests therefore assert the decision, the
triggered rule ID, and `overall_risk < 0.50` /
`risk_threshold_triggered is None`.

Exact risk values are deterministic but implementation-derived, so they are
pinned only in one clearly-labeled test
(`test_scoring_regression_pins_exact_golden_risk_values`):

```text
weights: security 0.15, operational 0.80, compliance 0.05, financial 0.00
push actions normalize as not-reversible  → operational 0.40
benign (policy ALLOW):     0.80 × 0.40             = 0.32
policy-matched (≠ ALLOW):  0.32 + 0.05 × 0.70      = 0.355
```

The same classification applies elsewhere: `role == "admin"`, urgency
mapping, uuid5 delivery-id action IDs, and `actor_id` values are
implementation-regression pins, labeled as such in comments — not product
contracts.

## Updating a golden expectation intentionally

A policy or scoring change that alters a golden outcome must update, **in the
same change**:

1. the policy (`policies/default.yaml` or
   `tests/fixtures/policies/integration_github.yaml`);
2. the golden assertions in `tests/test_integration_*.py`;
3. the tables and derivations in this document;
4. the release/change notes.

A golden test failing after an unrelated edit means the edit changed a
product decision — treat it as a regression, not a test to loosen.

## Audit tamper testing

`audit_log` is append-only (enforced by SQLite triggers), so the corruption
test uses a controlled recipe
(`tests/integration_support.py::tamper_hash_covered_column`): capture the live
trigger SQL from `sqlite_master`, drop the trigger, modify one hash-covered
column, re-execute the captured SQL verbatim. The trigger **must** be
restored — the CLI's `is_schema_current()` gate validates trigger presence and
SQL before chain verification runs, and the suite proves the post-tamper
failure is chain-based (`entry_hash_mismatch`), not a schema rejection.

## Boundaries the integration suite does not cover

- live GitHub delivery over the network (the `POST /webhooks/github` route is
  covered by `tests/test_webhooks_github_route.py`, but real GitHub delivery is not);
- commit-content secret scanning (webhook metadata only — see above);
- multi-worker deployment (unsupported in Phase 0) and multi-writer SQLite;
- the Docker runtime (Task 4.5, `-m docker`);
- external notification delivery.
