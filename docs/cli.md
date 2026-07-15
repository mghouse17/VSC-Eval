# CLI Reference

Voscus Core ships three command-line tools: `evaluate`, a local preview
evaluator that runs a caller-supplied `Action` through the exact same
canonical engine path as `POST /evaluate`; `approvals`, for reviewing and
resolving pending human approvals recorded by earlier evaluations; and
`audit`, a strictly read-only inspector for the audit trail.

> **`voscus evaluate` performs local preview evaluation of caller-supplied
> actions. It does not authenticate connector observations and always uses
> `facts_source=unverified_input`.**

---

## Invoking the command

This project is not currently packaged for installation (no `[project]` /
`[build-system]` table in `pyproject.toml`), so there is no literal `voscus`
executable yet. Invoke the module directly:

```bash
python -m voscus evaluate --action-json action.json
```

A real `voscus` console script would require adding standard Python
packaging to this repository — out of scope for this task, and not needed for
local use.

**Working directory note:** the default `--policy` path
(`policies/default.yaml`, used when neither `--policy` nor
`VOSCUS_POLICY_PATH` is set) is resolved **relative to the current working
directory**, not the repository root or the package location. Either run the
command from the repository root, or pass an explicit `--policy
path/to/policy.yaml`.

---

## `evaluate`

### Flags

| Flag | Required | Default | Meaning |
|---|---|---|---|
| `--action-json PATH` | yes | — | Path to a JSON file containing the Action to evaluate |
| `--policy PATH` | no | `$VOSCUS_POLICY_PATH` or `policies/default.yaml` | Policy YAML file to evaluate against |
| `--json` | no | off | Print the canonical result as JSON instead of a human-readable summary |
| `--verbose` / `-v` | no | off | Emit one metadata-only log line to stderr per run |

### Action JSON format

Two forms are accepted; the file is detected automatically:

**Bare form** (the canonical form — this is what `Action.from_dict()` expects
natively):

```json
{
  "agent_id": "agent-1",
  "action_type": "code_write",
  "execution_scope": "repository",
  "target_system": "github",
  "target_resource": "repo:org/project",
  "context": { "goal": "Update the README", "plan": null, "environment": "staging" },
  "permissions": { "roles": ["engineer"], "can_override": false, "requires_approval": false },
  "reversibility": { "is_reversible": true, "difficulty": "easy", "time_estimate": null },
  "payload": {}
}
```

**Wrapper form** — a root object with a single `"action"` key:

```json
{ "action": { "agent_id": "agent-1", "action_type": "code_write", "...": "..." } }
```

**Precedence:** if the parsed root object contains an `"action"` key, the
wrapper form is used, and the root **must contain only that key** — any
sibling field (`facts_source`, `policy_version`, `decision`, `risk_scores`,
`blast_radius`, `observation`, `triggered_rules`, `explanation`, or anything
else) causes the file to be rejected as invalid, exactly like `POST
/evaluate`'s strict top-level allowlist. If there is no `"action"` key, the
root object itself is treated as the bare Action dict — and
`Action.from_dict()`'s own schema strictness rejects any of those same
fields if they appear there instead, since none of them are valid Action
fields. Either way, the server/engine derives every evaluation field itself;
nothing from the file can become an authoritative result.

`id` and `timestamp` are optional in both forms and are auto-generated if
omitted.

### Example

```bash
python -m voscus evaluate --action-json action.json --policy policies/default.yaml
```

```text
Decision: ALLOW
Facts Source: unverified_input
Policy Version: 2026.05.19

Risk Scores:
  overall_risk: 0.00
  security_risk: 0.00
  operational_risk: 0.00
  compliance_risk: 0.00
  financial_risk: 0.00

Blast Radius:
  scope: team
  systems: github
  affected_users: unknown
  is_reversible: True
  recovery_difficulty: easy
  recovery_time_minutes: 30

Triggered Rules:
  - none

Explanation:
  Allowed because no blocking policy matched and overall risk is within threshold
```

(Captured from a real run against the shipped `policies/default.yaml` —
field values will differ for other actions/policies, but the shape is exact.) An action
with no triggered policy rules always prints `- none`; a nullable
`affected_users` always prints `unknown`, never a fabricated `0`. `Decision`
uses only the canonical vocabulary — `ALLOW`, `WARN`, `ESCALATE`, `BLOCK` —
never the legacy `REQUIRE_APPROVAL`.

### `--json` mode

```bash
python -m voscus evaluate --action-json action.json --json
```

Prints `json.dumps(result.to_dict(), indent=2, sort_keys=True)` verbatim —
the exact canonical `EvaluationResult` shape, identical to `POST /evaluate`'s
response body (minus `request_id`, which is an HTTP-only concept). Includes
`"facts_source": "unverified_input"` and a nullable
`"blast_radius": {"affected_users": null}` when user impact is unknown.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Evaluation completed — **any** decision, including `ESCALATE`/`BLOCK`, is still a successful run |
| `1` | Policy could not be loaded, a known engine-domain failure occurred, or an unexpected internal error occurred (sanitized) |
| `2` | CLI usage or input error: missing `--action-json`, file missing/unreadable, invalid UTF-8, malformed JSON, non-object JSON, invalid Action schema |

A nonzero exit code is never returned solely because the decision was not
`ALLOW`.

### Trust model

```python
result = evaluate_action(
    action=action,
    policy_set=policy_set,
    observation=None,
    facts_source=UNVERIFIED_INPUT,
)
```

`observation` is always `None` — the CLI never constructs a
`ConnectorObservation` from the input file, and `facts_source` is always
`"unverified_input"`, never `"connector_observed"`. This is not merely a
label on the output: the normalized `Action` itself remains low-trust input
and still hits real structural safeguards (e.g. the `data_mutate` /
`permission_grant` action-type escalation floor) and policy evaluation — a
crafted input file cannot use this command to produce an authoritative,
connector-observed result. Authenticated GitHub webhook evaluation goes
through `voscus.connectors.github.GitHubConnector.evaluate_verified`, not
this CLI.

### No persistence

`voscus evaluate` never writes to the database — no row is created in
`actions`, `decisions`, `escalations`, or `audit_log`. For a durable, audited
record, use `POST /decisions` instead.

### Errors and sanitization

Policy-loading and engine-domain failures never print `str(exc)` — the CLI
always prints a fixed, generic message
(`error: policy could not be loaded` / `error: action could not be
evaluated`) regardless of what the underlying exception says. The one
exception is the file-not-found message (`error: cannot read action JSON
file: <path>`), which echoes the path the operator themselves passed as a CLI
argument — that's normal CLI behavior, not a redaction concern, since it's
never remote/attacker-controlled content.

Unexpected exceptions (anything outside the known engine-domain exception
set) are also sanitized to exit code `1` — there is no project-wide debug
flag that exposes raw tracebacks.

### Logging (`--verbose`)

Without `--verbose`, the command prints only its normal stdout/stderr output
— no additional logging. With `--verbose`, one structured metadata-only line
is emitted to stderr:

- On success: `action_id`, `action_type`, `decision`, `policy_version`,
  `facts_source`.
- On failure: `exception_type` only — never the exception message.

**Never logged, at any verbosity:** the full action JSON, the action
payload, tokens, credentials, or raw exception text that might contain
user-controlled values.

---

## `approvals`

```bash
python -m voscus approvals list
python -m voscus approvals approve <ID> --reason "Checked code, looks good"
python -m voscus approvals reject <ID> --reason "Unsafe production change"
```

Reviews and resolves pending human approvals — the escalations created when
an evaluation's decision is `ESCALATE`. `<ID>` is the approval's escalation
ID (a UUID). Uses the same `DatabaseService` and canonical decision
vocabulary as the rest of Voscus Core; it does not introduce a second
approval model.

### Database

| Flag | Default |
|---|---|
| `--db PATH` | `$VOSCUS_DB_PATH` or `data/voscus.db` |

`approvals` commands **never create a database**. A missing path,
unreadable file, or incompatible schema is a fail-closed configuration
error (exit `1`) — never an invitation to silently create an empty
database at an operator-supplied location, the way a bare
`sqlite3.connect()` would.

Before trusting a caller-supplied database, the CLI verifies, in order:

1. **Exact migration-set match** — the database's applied
   `schema_migrations` rows must exactly equal this code's known migration
   set (enumerated from the checked-out `src/voscus/db/migrations/`
   directory). Behind *or* ahead of what this code knows is treated as
   incompatible; there is no forward-compatibility guarantee for databases
   migrated by a newer version of Voscus Core.
2. **Full column coverage** — every table the approval workflow reads or
   writes (`actions`, `decisions`, `escalations`, `audit_log`) must have
   every column that workflow depends on, including `audit_log`'s complete
   write-dependency column set, not just the subset later read back.
3. **Audit-immutability trigger definitions** — the two `BEFORE
   UPDATE`/`BEFORE DELETE` triggers on `audit_log`
   (`prevent_audit_log_update`, `prevent_audit_log_delete`) must exist
   *and* their SQL must match the expected definition (whitespace/case
   folded) — a same-named no-op trigger does not pass. There is no
   separate "hash-chain enforcement" trigger to check:
   `previous_hash`/`entry_hash` are plain nullable columns computed at the
   application layer, not enforced by SQLite. Likewise, no index is
   required here — every query this workflow issues is either a
   primary-key lookup or a full scan that is correct with or without one,
   only slower.

This CLI is repository-local only (no packaging); migration files are read
directly from the checked-out `src/voscus/db/migrations/` directory. If
real Python packaging is added later, migration files must ship as package
data and this check re-verified against that distribution mode.

### `list`

| Flag | Required | Default | Meaning |
|---|---|---|---|
| `--db PATH` | no | see above | Database to read |
| `--limit N` | no | `100` | Maximum approvals to list (`1`-`1000`) |
| `--json` | no | off | Print as JSON instead of a table |

Lists escalations with `status = 'pending'`, ordered by `(created_at ASC,
escalation_id ASC)`. Every pending approval must be linked to an
`ESCALATE` decision — human review only ever resolves an `ESCALATE`; it
never creates a review lifecycle for `ALLOW`, `WARN`, or `BLOCK`. If a
pending escalation is linked to anything else, the database has been
damaged or edited outside the application, and `list`/`approve`/`reject`
all fail closed (exit `1`) rather than surface it as an ordinary approval.

### `approve` / `reject`

```bash
python -m voscus approvals approve <ID> --reason "..." [--reviewed-by NAME] [--db PATH] [--json]
python -m voscus approvals reject  <ID> --reason "..." [--reviewed-by NAME] [--db PATH] [--json]
```

| Flag | Required | Meaning |
|---|---|---|
| `<ID>` | yes | Approval (escalation) ID — canonicalized as a UUID |
| `--reason` | yes | Why this decision was made |
| `--reviewed-by` | no | Reviewer label (max 320 chars) — see below |

**State transitions.** Only `pending → approved` and `pending → rejected`
are valid. The conditional `UPDATE ... WHERE status = 'pending'` inside the
store layer is the sole arbiter of a resolution race — there is no
busy-timeout or retry logic. A losing concurrent caller receives an
approval-domain result, not a raw database error: unknown ID and
already-resolved ID both exit `2`, distinguished only by the printed
message (`not found` vs. `already resolved`), never by exit code.

**`--reviewed-by` is a self-asserted audit label. The approvals CLI does
not authenticate the reviewer's identity.** There is no identity-
verification mechanism in this CLI — the value is recorded as-is (or
`"unknown"` if omitted) and stored audit rows carry
`"reviewer_identity_source": "cli_self_asserted"` alongside it. Neither
the CLI's human-readable output, its `--json` output, nor this
documentation ever describes a reviewer as "verified" or "authenticated."

**Audit integrity.** A resolution whose newly persisted audit event cannot
be validated for content, actor, linkage, and entry-hash self-consistency
is rolled back entirely. Full historical chain integrity remains the
responsibility of `verify_audit_chain()`.

> Approving or rejecting an escalation records human feedback. It does not
> rewrite the original engine decision or risk assessment.

The confirmation line omits the full reason (`Escalation <ID> approved by
<reviewer>.`); `--json` returns the full, verified-persisted record.

### JSON shape

`list`, `approve`, and `reject` share one stable key set:

```json
{
  "id": "...", "decision_id": "...", "action_id": "...",
  "action_type": "...", "agent_id": "...",
  "role": "...", "urgency": "...", "status": "...",
  "created_at": "...", "resolved_at": "...",
  "decision": "ESCALATE", "policy_version": "...", "overall_risk": 0.42,
  "reason": null, "reviewed_by": null, "review_outcome": null
}
```

`reason`/`reviewed_by`/`review_outcome` are always present but `null` for
`list` records (nothing has been reviewed yet) — one shape across all
three commands, never a key that appears only sometimes.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success — including an empty pending queue |
| `1` | Database unavailable/incompatible schema, a database operation failed, or an unexpected internal error (sanitized) |
| `2` | Approval-domain conflict: invalid input, unknown ID, already-resolved ID, or a missing positional `<ID>` |

### No persistence side effects on `list`

`approvals list` only reads. `approvals approve`/`reject` write exactly
once, atomically, through `DatabaseService.resolve_approval()` — the
status update and its audit event share one transaction with every
verification check above; nothing partially commits.

---

## `audit`

```bash
python -m voscus audit log
python -m voscus audit log --agent claude-code
python -m voscus audit log --days 7
python -m voscus audit log --action-type code_write
python -m voscus audit log --decision ESCALATE
python -m voscus audit log --limit 100
python -m voscus audit log --json
python -m voscus audit log --verify
```

> `voscus audit log` is read-only. It does not create, migrate, repair, or
> mutate the Voscus database.

Lists rows from the audit trail (`audit_log`, enriched with linked
`actions`/`decisions` context) through `DatabaseService.list_audit_entries()`.
Filters combine with logical **AND**.

### Database

Same resolution as `approvals` — `--db PATH`, else `$VOSCUS_DB_PATH`, else
`data/voscus.db`. `audit log` never creates a database, and opens its
connection in genuine SQLite `mode=ro` (`connect_db(existing_only=True,
read_only=True)`) — a real backstop enforced by SQLite itself, not just an
application-level convention: any accidental write attempt is rejected by
SQLite with `sqlite3.OperationalError`, not silently allowed.

### Filters

| Flag | Meaning |
|---|---|
| `--agent AGENT_ID` | `actions.agent_id` — **not** `audit_log.actor_id` (a different field; system/human review events use `actor_id` values like `"voscus"` or a reviewer label). Non-empty after trimming, max 320 characters. |
| `--days N` | `audit_log.created_at >= (current UTC time − N days)`. `1 <= N <= 3650`. |
| `--action-type TYPE` | `actions.action_type`, validated against the canonical `ActionType` vocabulary (`code_write`, `config_change`, `data_access`, `data_mutate`, `permission_grant`, `governance_decision`). |
| `--decision DECISION` | One of `ALLOW`, `WARN`, `ESCALATE`, `BLOCK` — the legacy `REQUIRE_APPROVAL` name is never accepted. Filters on the audit-native decision snapshot when present, falling back to the linked decision only when the audit row itself has none — never the reverse, so a tampered `decisions` row can't hide a matching audit-native row from a filtered query. |
| `--limit N` | `1 <= N <= 1000`, default `100`. |

An invalid filter (including an invalid `--days`) prints a sanitized
`error: ...` message to stderr and exits `2`. Filter values are never
echoed back in error output.

### Ordering

```sql
ORDER BY audit_log.rowid DESC
```

Newest first, using the same canonical insertion sequence
`verify_audit_chain()` walks (in the opposite direction) — not
`created_at` (displayed and filterable, but not guaranteed monotonic:
clock adjustments and imported/backdated data can make it non-monotonic
without that being corruption) and not `audit_id` (a random UUID with no
ordering meaning).

An empty result is not an error:

```text
No audit records found.
```

Exit code `0`.

### Table columns

```text
ID          EVENT                AGENT         ACTION_TYPE   DECISION   RULES        RISK   REVIEW    TIMESTAMP
```

- **ID** — the full audit UUID (never truncated).
- **RULES** — matched policy rule IDs, comma-joined, or `-` when none.
- **RISK** — the decoded `overall_risk`, formatted `0.76`, or `unknown`
  when the row has no linked decision (an `action_recorded`/
  `policy_reloaded` event) — never displayed as `0`.
- **REVIEW** — the human-review **outcome only** (`approved`/`rejected`/
  `-`). The full reason is never shown in table mode — reasons may
  contain sensitive operational context. Use `--json` for the full
  record.

Every string cell is passed through a control-character sanitizer before
printing: a corrupted or adversarial stored value (a newline or an ANSI
terminal-escape sequence in an `agent_id`, for example) is rendered as a
`\xHH`-escaped literal, never as raw bytes that could manipulate the
terminal or break the table's line structure. `--json` output does not
apply this — JSON's own string escaping already neutralizes control
characters safely.

### JSON output

```json
{
  "id": "audit-uuid",
  "event_type": "decision_recorded",
  "timestamp": "2026-07-12 02:30:00",
  "agent_id": "claude-code",
  "action_id": "action-uuid",
  "action_type": "code_write",
  "decision_id": "decision-uuid",
  "escalation_id": null,
  "decision": "ESCALATE",
  "policy_version": "2026.07.12",
  "rules": ["prod-write"],
  "overall_risk": 0.76,
  "human_review": {
    "outcome": "approved",
    "reviewed_by": "alice",
    "reviewer_identity_source": "cli_self_asserted",
    "reason": "Checked code, looks good"
  }
}
```

One stable key set for every record; `human_review` is `null` when the
row has no recorded review. `event_type` uses the real, canonical values
this codebase writes (`action_recorded`, `decision_recorded`,
`escalation_created`, `escalation_resolved`, `policy_reloaded`,
`human_review_recorded`). Hash fields (`previous_hash`/`entry_hash`) are
never included — they aren't part of this query's data at all (see
`--verify` below for hash verification).

> `cli_self_asserted` identifies the CLI input channel; it does not prove
> that a reviewer label was supplied or authenticated.

Legacy rows written before Task 4.3 (via `approvals approve`/`reject`'s
predecessor) are decoded too: `reviewer_identity_source` reads
`"legacy_unspecified"` for those (a reviewer label *was* recorded, its
provenance simply wasn't tracked yet) and `"not_provided"` only when no
reviewer label exists at all.

### `--verify`

Runs a full audit-chain hash verification
(`voscus.db.audit_hash.verify_audit_chain()`) **before** listing, inside
the same explicit database transaction as the listing itself
(`DatabaseService.read_snapshot()`) — both observe the identical snapshot,
so a concurrent write between verification and display can't make the
displayed rows disagree with what was verified.

- **Valid**: prints `Audit chain: valid` (stdout in table mode; **stderr**
  in `--json` mode, so `--json --verify` still produces nothing but a
  valid JSON array on stdout — `--verify`'s status line never corrupts
  machine-readable output), then the listing.
- **Invalid**: prints a sanitized `error: audit chain verification failed`
  and exits `1`. The listing is never queried — a chain that fails
  verification is never displayed next to an implicit claim that it's
  trustworthy.

Without `--verify`, **no chain verification runs at all** — ordinary
`voscus audit log` output never claims or implies the chain is valid.

> `--verify` validates the `audit_log` hash chain. Fields enriched from
> linked action or decision records are displayed as contextual joins and
> are not independently authenticated by the audit hash chain unless a
> matching audit-row snapshot exists and was compared.

Concretely: `decision`, `overall_risk`, and `rules` are validated against
the audit-native (hash-covered) snapshot when the specific event type
carries one (`decision_recorded` always does; `escalation_resolved`
carries `decision` but not risk/rules) — a linked `decisions` row edited
directly (it has no immutability trigger, unlike `audit_log`) is detected
and rejected as a fail-closed `DatabaseError` if it disagrees with the
audit-native value. `agent_id`, `action_type`, and `policy_version` have
**no** audit-native counterpart at all (`audit_log` has no
`policy_version` column, and agent/action-type context always comes from
the joined `actions` row) — they are always supplemental joined context,
never independently hash-verified, with or without `--verify`.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success — including zero matching records |
| `1` | Database unavailable/incompatible schema, a database read failed, `--verify` found an invalid chain, or an unexpected internal error (sanitized) |
| `2` | Invalid filter (`--agent`, `--days`, `--action-type`, `--decision`, `--limit`) |

A non-`ALLOW` decision or a rejected human review in the results never
produces a non-zero exit code by itself.

### Limitations

- Local database access only — there is no remote audit API.
- Human-review reasons are hidden in table mode; use `--json` to retrieve
  them.
- No automatic repair of an invalid audit chain — `--verify` reports, it
  never fixes.
- Ordinary listing output never claims chain validity; only an explicit
  `--verify` run does, and only for the fields it actually covers (see
  above).
