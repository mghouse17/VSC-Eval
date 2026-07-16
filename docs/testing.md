# Testing Guide

## Running the suite

From the repository root:

```powershell
# Full suite with coverage (CI runs the same; coverage floor is 80%)
pytest --cov=src/

# Windows convenience runner (creates/reuses .venv, installs dev deps)
.\scripts\test.cmd

# Only the cross-system integration suite (Task 4.6)
pytest -m integration -q

# One integration module
pytest tests/test_integration_golden_decisions.py -q
```

`--strict-markers` is enabled: any new marker must be registered in
`pyproject.toml` under `[tool.pytest.ini_options] markers` or collection fails.

## Markers

| Marker        | Meaning                                                                                          |
| ------------- | ------------------------------------------------------------------------------------------------ |
| `docker`      | Requires a reachable local Docker daemon (skips automatically otherwise). Task 4.5 scope.        |
| `integration` | Cross-system integration tests: webhook bytes → policy → persistence → escalation → audit → CLI. Fully in-process — no Docker, no network, no sleeps. |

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

There is **no HTTP webhook route yet**. The authenticated pipeline exists as
an in-process composition of real components, and the integration suite runs
exactly that composition (`tests/integration_support.py::process_github_event`):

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
`REQUIRE_APPROVAL` is a deprecated enum alias that serializes as `"ESCALATE"`;
it must not appear in new tests, API responses, CLI output, or fixtures — the
integration suite asserts its absence.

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

- live GitHub delivery over HTTP (no webhook route exists yet);
- commit-content secret scanning (webhook metadata only — see above);
- multi-worker deployment (unsupported in Phase 0) and multi-writer SQLite;
- the Docker runtime (Task 4.5, `-m docker`);
- external notification delivery.
