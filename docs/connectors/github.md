# GitHub Connector

The GitHub connector (`voscus.connectors.github.GitHubConnector`) converts GitHub
webhook events into the canonical Voscus `Action` model plus a `ConnectorObservation`
of connector-derived facts. It contains no policy or decision logic, makes no network
requests during normalization, and produces deterministic output.

```python
from voscus.connectors.github import GitHubConnector

connector = GitHubConnector.from_env()   # reads VOSCUS_GITHUB_TOKEN (optional)
action, observation = connector.normalize_event(
    event_type="push",                   # the X-GitHub-Event header value
    payload=webhook_body,                # parsed JSON webhook payload
    delivery_id=delivery_header,         # the X-GitHub-Delivery header value
)
```

---

## Supported Event Types

| Event | GitHub `action` | Voscus `action_type` | Reversibility difficulty |
|---|---|---|---|
| `push` (normal) | — | `code_write` | `medium` |
| `push` (forced) | — | `data_mutate` | `hard` |
| `pull_request` | `opened` / `synchronize` / `reopened` | `code_write` | `medium` |
| `pull_request` | `closed` + merged | `data_mutate` | `medium` |
| `pull_request` | `closed`, not merged | `governance_decision` | `medium` |
| `create` | branch or tag | `config_change` | `medium` |
| `delete` | branch or tag | `data_mutate` | `hard` |

Any other event type — and any `pull_request` action outside the table — raises
`UnsupportedGitHubEventError`. Event types are compared case-sensitively
(`"Push"` is rejected).

Notable mapping decisions:

- **Forced push → `data_mutate`.** A force push rewrites repository history; it is
  a data mutation, not a plain code write.
- **PR closed without merge → `governance_decision`.** No code is written; the event
  records a decision about a proposed change.
- **Create branch/tag → `config_change`, not `data_mutate`.** Branch creation is
  routine development activity and must not inherit the `data_mutate` engine
  escalation floor.

---

## Repository Mapping

| Action field | Value |
|---|---|
| `target_system` | `"github"` |
| `target_resource` | `f"repo:{repository.full_name}"` (e.g. `repo:octocat/hello-world`) |
| `agent_id` | `sender.login` (who triggered the event) |
| `execution_scope` | `"repository"` — always; see "No production inference" |
| `context.environment` | `"unknown"` — always |
| `permissions.roles` | `()` — always; see "No fabricated roles" |

---

## Trust Model

### No production inference

A webhook cannot prove that a branch or tag deploys to production. The connector
therefore never claims production scope:

- `execution_scope` is always `"repository"`.
- `context.environment` is always `"unknown"`.
- `ConnectorObservation.environment` is always `None`.

Observed facts are preserved without being converted into authority:
`payload["is_default_branch"]` (push) and `payload["is_default_base"]` (PR) record
that the default branch was involved; `payload["ref_type"]` records tags. Mapping
branches/tags to deployment tiers requires explicit connector configuration
(future work).

### Reversibility semantics

- `Action.reversibility.is_reversible` is **always `False`**, meaning *"not safely
  reversible in the absence of trusted enrichment"* — not *"physically impossible
  to reverse."* Old commits may still exist; deleted refs may be recreatable.
- `ConnectorObservation.is_reversible` is **always `None`**: a webhook proves what
  happened, not that recovery is or is not possible. Destructive facts are preserved
  as payload fields (`forced=True`; the `delete` event type itself).
- Difficulty is `"hard"` for confirmed-difficult events (force push, delete) and
  `"medium"` elsewhere; never `"easy"`.

### File trust boundary

Observed changed files cross the trust boundary via `ConnectorObservation`:

| Observation field | Push value | Meaning |
|---|---|---|
| `files_changed` | sorted, deduplicated tuple of paths from commit data | files the connector **observed** as changed |
| `target_files` | `None` | reserved for connectors that can verify **intent** |
| `files_changed_complete` | `False` | GitHub truncates commit file lists on large pushes |

`files_changed_complete=False` means the list may be incomplete — the absence of a
file must never be read as proof it was unaffected, and the blast-radius engine
treats incomplete lists as expandable, never narrowing. The same lists appear in
`action.payload` for API visibility only; engines never read risk-relevant values
from payload.

`pull_request` webhooks carry no file lists, and the connector does not fabricate
them: `files_changed` is `None` for PR events. Enrichment via the authenticated
PR files API is a future task.

### No fabricated roles

`permissions.roles` is always the empty tuple. The webhook proves sender identity,
not repository permission. Only authenticated GitHub API enrichment may populate
roles.

### Normalization is not authenticated provenance

`normalize_event` establishes **structure**, not provenance. Its output must not be
stamped `facts_source = connector_observed`. Webhook signature verification
(`X-Hub-Signature-256` via `hmac.compare_digest`) and provenance assignment belong
in the authenticated webhook ingestion layer — deferred to the next
connector-security task.

---

## Action Identity and Idempotency

`Action.id` is a deterministic UUIDv5:

- **Preferred:** derived from `delivery_id` (the `X-GitHub-Delivery` header).
  GitHub guarantees this unique per delivery, so webhook retries produce the same
  `Action.id` instead of unrelated actions. The value is stripped of surrounding
  whitespace before derivation and must be a non-empty string of at most 256
  characters.
- **Fallback (no `delivery_id`):** derived from a canonical SHA-256 hash of
  immutable event fields (repository id, event type, and per-event fields such as
  before/after SHA, PR number + head SHA + `updated_at`, or ref + ref_type).
  This fallback is a **best-effort deduplication key, not guaranteed unique event
  identity** — rapid repeated lifecycles of the same ref (delete, recreate, delete)
  can collide. Its use is limited to tests and offline normalization.

**Production webhook ingestion must supply `X-GitHub-Delivery` as `delivery_id`.**

All keys carry a `github:` prefix so identifiers can never collide with other
connectors deriving UUIDs in the same namespace.

## Timestamps

`ConnectorObservation.observed_at` is taken from GitHub-provided timestamps
(`head_commit.timestamp` for pushes), normalized to UTC:

- missing timestamp → `None`
- valid ISO 8601 → timezone-aware UTC `datetime`
- present but malformed or timezone-naive → `InvalidGitHubEventError`

The connector never substitutes the current wall-clock time.

---

## Authentication

| Variable | Purpose |
|---|---|
| `VOSCUS_GITHUB_TOKEN` | Optional. Reserved for future API enrichment (PR file lists, role lookup). |

The token is **not used** in Phase 0 — pure webhook normalization performs no
network requests and needs no authentication. The token is stored privately on the
connector, never logged, never serialized, and never included in `repr()` or
exception messages.

---

## Errors

| Exception | Raised when |
|---|---|
| `GitHubConnectorError` | Base class for all connector errors |
| `UnsupportedGitHubEventError` | Event type or `pull_request` action not supported |
| `InvalidGitHubEventError` | Payload is not a mapping; malformed timestamp; bad `delivery_id` |
| `MissingGitHubFieldError` | Required field absent — message names the dotted path (e.g. `repository.full_name`), never dumps the payload |
| `GitHubAuthenticationError` | Reserved for future authenticated enrichment |

---

## Current Limitations

- **No live API enrichment** — `VOSCUS_GITHUB_TOKEN` is stored but unused; PR file
  lists and sender roles require the authenticated GitHub API (deferred).
- **`files_changed_complete=False` always** — webhook commit data may be truncated.
- **No production inference** — `execution_scope` is always `"repository"`;
  deployment-tier mapping requires explicit configuration (future work).
- **Webhook signature verification deferred** — output must not be treated as
  `connector_observed` until `X-Hub-Signature-256` verification exists.
- **Only 4 event types** — `push`, `pull_request`, `create`, `delete`. Not covered:
  `release`, `workflow_run`, `workflow_dispatch`, repository settings/permission
  events, and all other webhook families.
- **Fallback identity can collide** — rapid repeated create/delete of the same ref
  without `delivery_id`; production ingestion must pass the delivery header.
- **Payload file paths have zero engine influence** — only `ConnectorObservation`
  file fields feed blast-radius inference.
