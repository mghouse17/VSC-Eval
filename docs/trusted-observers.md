# Trusted Content Observers

`voscus.observers` is a narrow, high-signal **trusted-observation layer** that
inspects the **actual proposed content** of a guarded operation — the staged Git
diff, the bytes about to be written, or the parsed shell command — **before it
executes**, derives risk facts from that content, and folds them into the
**existing** `ConnectorObservation` / `payload.observed` seam that the risk and
decision engines already trust. It adds **no** second policy engine, risk engine,
execution lifecycle, approval system, or audit chain: the observer **reports facts;
policy decides**.

The headline behaviour: an agent proposes a commit whose staged diff contains a
credential. Voscus scans the **real staged diff**, sets
`ConnectorObservation.secrets_detected = true` and
`payload.observed.secret_detected = true`, the existing `git.yaml` policy returns
**BLOCK**, and the commit **never executes**.

## Why this layer exists

Before this layer, the guarded connectors were **shallow about content**:

- `guarded_files` / `guarded_shell` set `secrets_detected` from **path sensitivity**
  or **declared env secrets** — never from scanning the bytes.
- `guarded_git` derived only `--numstat` counts — it never scanned the diff.

So Voscus could not block a commit whose **real staged diff** contained a planted
AWS credential. This layer reads the actual content and derives the missing
high-signal facts, so policy can decide from what is **actually being written**,
never from agent-declared risk.

## Design invariants

- **Observe before execution.** Each connector already builds its
  `ConnectorObservation` / `payload.observed` in its preflight/normalizer, **before**
  the executor runs. The observer is invoked there and its findings merged in, so the
  invariant *capture → inspect → observe → decide → approve → execute-only-if-
  authorized* holds by construction. The observer never inspects an already-executed
  operation.
- **Read the real content, not caller metadata.** Findings come from the staged diff
  bytes, the write payload bytes, or the canonical `(executable, argv)` — never from
  `payload.requested`.
- **Agent metadata can never override trusted findings.** Connector-observed facts
  flow through the authoritative findings → `ConnectorObservation` + derived
  `payload.observed` (the trusted channel, `facts_source = connector_observed`).
  Agent-declared values remain only in `payload.requested`, which policy-critical
  rules do not read. A spoofed `requested.secret_detected = false` cannot lower the
  decision.
- **Pure service, connector-owned I/O.** `TrustedObserverService` is pure (regex /
  parse over supplied content). The connectors own the I/O — `git diff --cached`, the
  request bytes, the argv — and pass content in. This keeps the observer trivially
  testable and connector-agnostic.
- **Bounded and fail-closed.** Every scan is bounded by byte / line / match / time
  limits. On any limit hit the scan stops, returns the partial **safe** findings,
  sets `scan_truncated = true` + a stable `scan_stop_reason`, and never continues
  silently as fully safe — the uncertainty is routed to policy via
  `files_changed_complete = false` and an observed `scan_truncated` flag.
- **Secret values never leave the scanner.** Findings carry only booleans, type
  names, counts, and digests — never the matched value, raw line, raw file, raw diff,
  or entropy candidate. Logs, errors, audit records, and demo output are redacted.

## Architecture

```
guarded operation captures proposed content (bytes / staged diff / parsed argv)
   → TrustedObserverService.inspect_*(...)      [bounded, pure — no I/O in the service]
   → TrustedObserverFindings                    (single authoritative representation)
   → normalization projects it ONCE:
        findings.observation_kwargs()   → ConnectorObservation fields
        findings.to_observed_payload()  → payload.observed  (derived, cannot drift)
   → existing evaluate_action → persist decision → approve → execute only if authorized
```

### The single authoritative findings object (R1)

A frozen `TrustedObserverFindings`
([observers/models.py](../src/voscus/observers/models.py)) is the **single**
authoritative representation of the trusted facts. Facts are never written into two
places independently: normalization projects the findings object **once**, in one
code path, into the two engine channels:

- `findings.observation_kwargs()` sets the **existing** `ConnectorObservation`
  fields — `secrets_detected`, `permission_escalation`, `critical`, and
  `files_changed_complete = not scan_truncated`. **No new `ConnectorObservation`
  field is added.**
- `findings.to_observed_payload()` derives the `payload.observed` sub-map from the
  **same** findings object. Facts with no `ConnectorObservation` slot — `force_push`,
  `history_rewrite`, `large_deletion`, `sensitive_path_touched`, `scan_truncated` —
  live only here. `payload.observed.secret_detected` **is** `findings.secret_detected`
  projected, not independently recomputed, so the two channels cannot drift.

`secrets_detected` and `permission_escalation` are already engine **ESCALATE-floor**
signals (`ENGINE_ESCALATE_SIGNALS` in
[decision_engine.py](../src/voscus/engine/decision_engine.py)), so a verified secret
floors the decision to ≥ ESCALATE even before a policy rule matches; a policy
`hard_block` takes it to BLOCK.

`to_observed_payload()` emits **only** the keys applicable to the `source_kind`, so a
fact the observer does not own for a given source (e.g. `force_push` on a staged
diff) never collides with a connector-owned observed key.

### Source-specific digest + stable stop-reason vocabulary (R2)

`content_digest` is namespaced by `source_kind` in audit metadata under a
source-specific key — `git_diff_sha256`, `file_content_sha256`, or
`shell_command_sha256` — never a single ambiguous `content_sha256`.

`scan_stop_reason` draws from a fixed, documented vocabulary (validated in
`models.py`): `max_bytes`, `max_lines`, `max_matches`, `timeout`, `binary_file`,
`unsupported_encoding`.

### Analyzers (O11)

`TrustedObserverService` is a composition of small, stable-id analyzers
(`active_analyzers = credential_scan, sensitive_path, diff_magnitude, shell_history`,
alongside `observer_version = 1`). Adding a future analyzer is an internal
registration — the connectors keep calling the same stable `inspect_git_operation` /
`inspect_file_write` / `inspect_shell_command` methods, so **no connector integration
point changes**. Per-analyzer execution outcomes are recorded in a diagnostic-only
field and never affect policy or audit semantics.

## What is detected

### Credential patterns (pattern-only by default)

[content_scan.py](../src/voscus/observers/content_scan.py) scans supplied text with a
curated set of **high-confidence** patterns aligned with the existing
`block-credential-in-payload` rule: AWS access-key IDs (`AKIA[0-9A-Z]{16}`),
private-key headers (`-----BEGIN … PRIVATE KEY-----`), GitHub tokens
(`gh[pousr]_…`), Slack / Google API keys, and context-anchored bearer tokens. Each
pattern is backtracking-safe. The scanner returns only `secret_detected`,
`secret_types`, `match_count`, and truncation — **never** the matched value.

A high-entropy heuristic is present but **OFF by default**; enable it with
`VOSCUS_OBSERVER_ENABLE_ENTROPY=1`. When enabled it fires only on a long, high-Shannon-
entropy token inside a secret-assignment context, biasing hard to false negatives.

### Sensitive paths

[sensitive_paths.py](../src/voscus/observers/sensitive_paths.py) reuses
`guarded_files.sensitivity.classify` and **unions** it with a supplementary observer
pattern set — `.github/workflows/**`, `infra/**`, `deploy/**`, `secrets/**`,
`.env` / `.env.*`, `*.tf` / `*.tfvars`, Kubernetes manifests, `Dockerfile`,
`docker-compose*.yml`, and lockfiles. No existing sensitivity rule is redefined.

### Diff magnitude

[diff_analysis.py](../src/voscus/observers/diff_analysis.py) parses
`git diff --cached --unified=0 --no-color` (a machine format, never localized text)
into added / removed line counts, deleted files, touched paths, and the
**added/modified content only** (for scanning). The observer derives the
`large_change` / `large_deletion` booleans from the `VOSCUS_OBSERVER_*` thresholds
(single config source) — the policy language matches booleans, not numeric `>`.

### Force-push / history-rewrite

[shell_analysis.py](../src/voscus/observers/shell_analysis.py) inspects the guarded
shell's **canonical** `(executable, argv)` (never re-splitting raw text): a git
executable with `push --force` / `-f` / `--force-with-lease` / `--mirror`, or
history-rewrite subcommands (`reset --hard`, `rebase`, `commit --amend`,
`filter-branch`) sets `force_push` / `history_rewrite`; a narrow set of privilege
commands (`sudo`, `doas`, `chmod 777`, …) sets `permission_signal`.

## TOCTOU: observed equals executed

The staged diff is scanned from the **same staged index** that `guarded_git` already
fingerprints as `staged_tree_oid`. Because `guarded_git` binds that OID into the
capability and revalidates it immediately before commit, the observed content and the
committed content cannot diverge — a staged change between observation and commit
raises `PreflightStaleError`. **The observer itself creates no new integrity
guarantee**; the observed-equals-executed binding is provided entirely by the
existing guarded-Git capability, which this layer reuses and does not modify.

## Observed fields emitted

`to_observed_payload()` always emits `secret_detected`, `sensitive_path_touched`, and
`scan_truncated`, plus these by `source_kind`:

| `source_kind`   | Additional `payload.observed` keys |
| --------------- | ---------------------------------- |
| `staged_diff`   | `added_lines`, `removed_lines`, `deleted_files`, `large_change`, `large_deletion` |
| `file_write`    | `large_change` |
| `shell_command` | `force_push`, `history_rewrite`, `permission_signal` |

`observation_kwargs()` sets `files_changed_complete = not scan_truncated`, and — when
the corresponding fact is true — `secrets_detected` + `critical` (on a detected
secret) and `permission_escalation` (on a permission signal).

## Findings → policy mapping

The observer sets facts; the shipped policies (`git.yaml`, `filesystem.yaml`,
`shell.yaml`) decide. Policy authors reference the observed fields below. A verified
secret / permission signal additionally floors to ≥ ESCALATE via the engine before
any rule matches; the `hard_block` rules take a detected secret to BLOCK.

| Observed fact | Source(s) | Shipped rule | Decision |
| ------------- | --------- | ------------ | -------- |
| `payload.observed.secret_detected` | git, filesystem | `git-block-secret-in-diff`, `fs-block-secret-in-write` (`hard_block`) | **BLOCK** |
| `payload.observed.sensitive_path_touched` | git | `git-approval-sensitive-path` (`require_approval`) | **ESCALATE** |
| `payload.observed.scan_truncated` | git | `git-approval-scan-truncated` (`require_approval`) | **ESCALATE** |
| `payload.observed.force_push` | shell | `shell-approval-force-push` (`require_approval`) | **ESCALATE** |
| `payload.observed.history_rewrite` | shell | `shell-approval-history-rewrite` (`require_approval`) | **ESCALATE** |
| `payload.observed.large_deletion` | git | `git-warn-large-deletion` (`warn`) | **WARN** |
| benign (no fact set) | all | — | configured low-risk decision (ALLOW) |

> **Force-push / history-rewrite escalate** (a deliberate design decision, consistent
> with `guarded_git`'s own force-push handling). A detected secret is the only content
> fact that BLOCKs; every other observed fact escalates or warns so a human stays in
> the loop.

## Configuration

All limits are read from the Voscus `Config`
([config.py](../src/voscus/config.py)) via `ObserverLimits.from_config()`, with
fail-safe defaults:

| Env var | Default | Meaning |
| ------- | ------- | ------- |
| `VOSCUS_OBSERVER_MAX_FILES` | `1000` | Max files considered per operation |
| `VOSCUS_OBSERVER_MAX_BYTES_PER_FILE` | `1048576` | Per-file byte cap (1 MiB) |
| `VOSCUS_OBSERVER_MAX_TOTAL_BYTES` | `5242880` | Total scanned byte cap (5 MiB) |
| `VOSCUS_OBSERVER_MAX_DIFF_LINES` | `50000` | Max diff lines parsed |
| `VOSCUS_OBSERVER_MAX_MATCHES` | `100` | Max credential matches before stopping |
| `VOSCUS_OBSERVER_TIMEOUT_MS` | `2000` | Per-scan time budget |
| `VOSCUS_OBSERVER_ENABLE_ENTROPY` | `false` | Opt-in high-entropy heuristic |
| `VOSCUS_OBSERVER_LARGE_CHANGE_LINES` | `500` | `large_change` threshold (added+removed) |
| `VOSCUS_OBSERVER_LARGE_DELETION_LINES` | `100` | `large_deletion` threshold (removed) |

## Redaction and audit

Audit metadata (`TrustedObserverFindings.to_audit_metadata()`) carries only the safe
fields: `observer_version`, `facts_source`, `source_kind`, `active_analyzers`,
counts, `secret_detected`, `secret_types`, `history_rewrite`, `force_push`,
`permission_signal`, `scan_truncated`, `scan_stop_reason`, and the source-specific
digest (`git_diff_sha256` / `file_content_sha256` / `shell_command_sha256`). A
regression test greps the serialized DB + audit log for a planted marker and asserts
its **absence**. The planted credential used in tests and the demo is AWS's
documented, non-functional example key `AKIAIOSFODNN7EXAMPLE`, which cannot
authenticate anywhere.

## Demo

`python examples/trusted_observer_demo.py` runs the real guarded-Git path against a
temporary repository through four scenarios:

1. A staged commit containing the planted AWS credential → observer reads the staged
   diff → `secret_detected = true` → **BLOCK**, `executed = false`, and the credential
   is never printed.
2. A CI-workflow change (`.github/workflows/deploy.yml`) → `sensitive_path_touched`
   → **ESCALATE**.
3. A benign source edit → **ALLOW**.
4. A large deletion → `large_deletion` → **WARN**.

At the end it verifies the audit hash chain and asserts the credential value is
absent from all audit metadata.

## Testing

pytest only:

- **`tests/test_observer_unit.py`** — credential patterns detected (AWS key,
  private-key header, `ghp_…`, bearer), no false positive on benign code, truncation
  sets `scan_truncated` + `scan_stop_reason`, matched value never in the result / repr.
- **`tests/test_observer_git.py`** — the golden cases through **real git**: planted
  AWS key in a real staged diff → `secret_detected` + `facts_source =
  connector_observed` → **BLOCK**, commit not executed, value absent everywhere;
  sensitive-path change → **ESCALATE**; agent spoofing (`requested.secret_detected =
  false` while real content has a secret) → observed wins → **BLOCK**.
- **`tests/test_observer_files.py`** — write bytes containing an AWS key →
  `secret_detected` → BLOCK.
- **`tests/test_observer_shell.py`** — canonical `git push --force` → `force_push` →
  ESCALATE.

Branch coverage on `src/voscus/observers` is ≥ 85%; the package lints 10.00/10.
