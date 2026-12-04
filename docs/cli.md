# CLI Reference

Voscus Core ships four command-line tools: `evaluate`, a local preview
evaluator that runs a caller-supplied `Action` through the exact same
canonical engine path as `POST /evaluate`; `approvals`, for reviewing and
resolving pending human approvals recorded by earlier evaluations; `audit`, a
strictly read-only inspector for the audit trail; `executions`, a read-only
viewer for one execution record; and `demo`, a self-contained walkthrough.

## `demo`

```bash
voscus demo          # interactive: you approve or reject each escalation
voscus demo --auto   # the human decisions are made for you (recordings, CI)
```

Watch Voscus stop a rogue coding agent, in about a minute, with nothing to set
up beyond Git on your `PATH`. Everything runs for real in a temporary folder
that is deleted afterwards: a Git repository with a local `origin` whose
protected `main` already holds a teammate's commit, the agent runtime with
guarded Git and the content observer, the bundled Git policy, a local Voscus
API server on a random loopback port with a one-time operator key, and the
audit chain.

1. The agent commits an ordinary change: **ALLOW**, the commit is created.
2. The agent commits a hard-coded AWS key (AWS's documented fake example key):
   **BLOCK**. The observer reads the real staged diff; the commit never happens
   and the key is stored nowhere.
3. The agent drops the teammate's commit and force-pushes `main`: **ESCALATE**
   (force, history rewrite, non-fast-forward, protected branch). Execution pauses
   until you decide.
4. The agent adds a test and pushes `main` normally: **ESCALATE** (protected
   branch).
5. The audit chain is verified.

Your decision is made with the real `voscus approvals approve|reject` command
against the demo's server, so the approval carries genuine authenticated
provenance. Interactive mode starts when stdin is a terminal; otherwise
(`--auto` or a pipe) it rejects the force push and approves the clean push.

The demo checks its own outcomes and exits `1` if anything did not happen
exactly as decided, including whichever choices you made, so it is also an
end-to-end smoke test of an installation. Missing Git is an error (exit `1`).

> **`voscus evaluate` performs local preview evaluation of caller-supplied
> actions. It does not authenticate connector observations and always uses
> `facts_source=unverified_input`.**

---

## Installing

Requires Python 3.12 or newer. The PyPI package is `voscus-cli`; it installs the
`voscus` command plus the `voscus` server package and the `voscus_sdk` client.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install voscus-cli
voscus --help
```

From a repository checkout, `pip install .` installs the same thing.
`python -m voscus ...` is always equivalent to `voscus ...`, and works from a
checkout without installing (with `src` on `PYTHONPATH`).

The production server extra (`pip install "voscus-cli[server]"`) adds
gunicorn, which runs on Linux/macOS only. Neither the CLI nor the local
development server needs it.

---

## Quickstart

Five minutes from install to a resolved approval in a verified audit trail.
`evaluate` needs no server; `approvals` needs a running Voscus API; `audit`
and `executions` read the server's database file directly.

### 1. Preview a decision (no server)

```bash
voscus evaluate --action-json action.json
```

Use the example `action.json` from [`evaluate`](#evaluate) below. With no
`--policy` this uses the bundled default policy (see
[Policy resolution](#policy-resolution)). Nothing is saved.

### 2. Start a local server

The server reads its settings from environment variables. These are the ones
the CLI flows need; every value below is a **local example — generate your own
random secrets** (at least 32 characters) for anything beyond a laptop.

| Variable | Who reads it | Purpose |
|---|---|---|
| `VOSCUS_DB_PATH` | server, `audit`, `executions` | SQLite file (default `data/voscus.db`) |
| `VOSCUS_AGENT_KEYS` | server | `agent_id=key` pairs agents authenticate with |
| `VOSCUS_OPERATOR_KEYS` | server | `operator_id=key` pairs humans use to resolve approvals |
| `VOSCUS_CURSOR_SIGNING_KEY` | server | ≥32-byte secret; **required** for `approvals list` (else `503 cursor_signing_unavailable`) |
| `VOSCUS_API_URL` | `approvals` | Server URL, e.g. `http://127.0.0.1:5000` |
| `VOSCUS_OPERATOR_KEY` | `approvals` | The key half of one `VOSCUS_OPERATOR_KEYS` entry |

```bash
# macOS/Linux (PowerShell: $env:NAME = "value")
export VOSCUS_DB_PATH=data/voscus.db
export VOSCUS_AGENT_KEYS="agent-1=local-agent-key-change-me-0000000000"
export VOSCUS_OPERATOR_KEYS="alice=local-operator-key-change-me-00000000"
export VOSCUS_CURSOR_SIGNING_KEY="local-cursor-key-change-me-000000000000"

flask --app voscus.app:create_app run --port 5000 --without-threads
```

**`--without-threads` is required.** The server holds one SQLite connection per
process; Flask's threaded development server would run requests on other
threads, which SQLite rejects, and every database route would return `500`.
(The Docker image runs gunicorn with one non-threaded worker and is not affected.)

The server uses `policies/default.yaml` relative to its working directory unless
`VOSCUS_POLICY_PATH` is set. From a repository checkout that just works. After a
plain `pip install`, point it at the default policy shipped in the package
(the server has no automatic fallback):

```bash
export VOSCUS_POLICY_PATH="$(python -c "import pathlib, voscus; print(pathlib.Path(voscus.__file__).parent / 'bundled_policies' / 'default.yaml')")"
```

### 3. Create an approval

`POST /evaluate` is a preview and saves nothing. An agent records a decision
with `POST /decisions`; an `ESCALATE` result creates a pending approval. A
production config change escalates under the default policy:

```bash
curl -X POST http://127.0.0.1:5000/decisions \
  -H "Authorization: Bearer local-agent-key-change-me-0000000000" \
  -H "Idempotency-Key: quickstart-1" \
  -H "Content-Type: application/json" \
  -d '{"action": {"agent_id": "agent-1", "action_type": "config_change",
       "execution_scope": "production", "target_system": "kubernetes",
       "target_resource": "cluster:prod",
       "context": {"goal": "Change config", "plan": null, "environment": "production"},
       "permissions": {"roles": ["engineer"], "can_override": false, "requires_approval": false},
       "reversibility": {"is_reversible": true, "difficulty": "easy", "time_estimate": null},
       "payload": {}}}'
```

(Agents normally do this through the `voscus_sdk` client rather than curl.)

### 4. Resolve it and check the audit trail

In a second terminal (the operator):

```bash
export VOSCUS_API_URL=http://127.0.0.1:5000
export VOSCUS_OPERATOR_KEY=local-operator-key-change-me-00000000
export VOSCUS_DB_PATH=data/voscus.db   # same file the server uses

voscus approvals list
voscus approvals approve <ID> --reason "Reviewed the change"
voscus audit log --verify
```

`approvals list` prints the pending approval's `ID`; after `approve`,
`audit log` shows `escalation_resolved` with review `approved`, and
`--verify` reports `Audit chain: valid`.

---

## Policy resolution

`evaluate` picks its policy in this order:

1. `--policy PATH`
2. `$VOSCUS_POLICY_PATH` (if set — even to an empty value)
3. `./policies/default.yaml`, **if it exists** in the current working directory
4. the default policy bundled inside the package (a byte-identical copy of the
   repository's `policies/default.yaml`)

The bundled policy is a fallback for "no policy chosen", never a recovery path:
if the path chosen by steps 1–3 is missing, unreadable, or invalid, the command
fails with `error: policy could not be loaded` (exit `1`) instead of silently
evaluating against a different policy. `--verbose` logs `policy_source=bundled`
to stderr when the bundled fallback is used. The output's `Policy Version` line always
shows which policy version decided.

---

## `evaluate`

### Flags

| Flag | Required | Default | Meaning |
|---|---|---|---|
| `--action-json PATH` | yes | — | Path to a JSON file containing the Action to evaluate |
| `--policy PATH` | no | see [Policy resolution](#policy-resolution) | Policy YAML file to evaluate against |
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
through the `POST /webhooks/github` ingress, not this CLI.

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
ID. Every approval command calls the authenticated Approval Lifecycle API;
the CLI never opens or writes the Voscus database.

Set `VOSCUS_API_URL` and `VOSCUS_OPERATOR_KEY`, or pass `--api-url`. The
credential has no command-line flag so it does not appear in shell history or
the process list. The server derives the reviewer from that credential.
`--reviewed-by` and `--db` are intentionally unsupported.

### `list`

| Flag | Required | Default | Meaning |
|---|---|---|---|
| `--api-url URL` | no | `$VOSCUS_API_URL` | Approval API base URL |
| `--limit N` | no | `100` | Maximum approvals to list (`1`-`1000`) |
| `--json` | no | off | Print as JSON instead of a table |

Calls `GET /approvals?status=pending`; ordering and integrity validation are
owned by the server.

### `approve` / `reject`

```bash
python -m voscus approvals approve <ID> --reason "..." [--api-url URL] [--json]
python -m voscus approvals reject  <ID> --reason "..." [--api-url URL] [--json]
```

| Flag | Required | Meaning |
|---|---|---|
| `<ID>` | yes | Approval ID |
| `--reason` | yes | Why this decision was made |
| `--api-url URL` | no | Approval API base URL |

Only the server applies the compare-and-swap transition and audit write. The
request body contains `reason` only; reviewer identity is never caller supplied.

### Request safety

Every approval request carries the operator credential, so the CLI controls
exactly where it goes:

- **The ID is always one path segment.** `<ID>` is percent-encoded with no
  safe characters, so `/`, `?`, `#` and `..` inside it cannot add path
  segments, a query or a fragment. An ID like `../admin/reload-policy#` is
  sent as `/approvals/..%2Fadmin%2Freload-policy%23/approve`, never as a request
  to another endpoint. IDs are otherwise treated as opaque strings; ordinary
  IDs are sent unchanged.
- **Impossible IDs are refused locally** (exit `2`, `error: invalid approval
  id`, no request): empty or whitespace-only, `.`, `..`, or containing
  non-printable characters.
- **Redirects are never followed.** A `3xx` from the API fails with exit `1`
  (`approval API redirected (302); redirects are not followed …`) instead of
  re-sending the credential to the redirect target. Point `VOSCUS_API_URL` at
  the final URL (for example the `https://` one).
- `VOSCUS_OPERATOR_KEY` must be printable ASCII; anything else is a
  configuration error (exit `1`) before any request is made.

> Approving or rejecting an escalation records human feedback. It does not
> rewrite the original engine decision or risk assessment.

The confirmation line omits the full reason; `--json` returns the server record.

### JSON shape

JSON mode emits the API's approval object or approval list directly.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success — including an empty pending queue |
| `1` | API configuration, transport, authentication, or server failure |
| `2` | Local CLI usage error |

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

Database resolution is `--db PATH`, else `$VOSCUS_DB_PATH`, else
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
