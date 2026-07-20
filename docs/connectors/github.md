# GitHub Connector

The GitHub connector (`voscus.connectors.github.GitHubConnector`) converts GitHub
webhook events into the canonical Voscus `Action` model plus a `ConnectorObservation`
of connector-derived facts, and can evaluate them through the core engine in-process.
It contains no policy or decision logic, makes no network requests, and produces
deterministic output.

It is served over HTTP at **`POST /webhooks/github`** (see [../api.md](../api.md)):
that route verifies the `X-Hub-Signature-256` HMAC, evaluates the event with the
trusted `ConnectorObservation` (`facts_source="connector_observed"`), and persists
an audited decision. The route is idempotent for GitHub's at-least-once retries.

```python
from voscus.connectors.github import GitHubConnector, GitHubWebhookVerifier

connector = GitHubConnector.from_env()   # reads VOSCUS_GITHUB_TOKEN (optional)

# Normalization only:
action, observation = connector.normalize_event(
    event_type="push",                   # the X-GitHub-Event header value
    payload=webhook_body,                # parsed JSON webhook payload
    delivery_id=delivery_header,         # the X-GitHub-Delivery header value
)

# Verified evaluation (authoritative observation):
verifier = GitHubWebhookVerifier(app.config["VOSCUS_GITHUB_WEBHOOK_SECRET"])
event = verifier.verify(
    raw_body=request_bytes,              # EXACT raw request body bytes
    signature_header=sig_header,         # X-Hub-Signature-256
    event_type="push",
    delivery_id=delivery_header,
)
result = connector.evaluate_verified(event, policy_set)   # EvaluationResult

# Preview evaluation (advisory; observation withheld):
result = connector.evaluate_preview("push", webhook_body, policy_set)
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

## Webhook Verification

`GitHubWebhookVerifier` verifies `X-Hub-Signature-256` over the **exact raw request
bytes** using HMAC-SHA256 and `hmac.compare_digest`. Its output,
`VerifiedGitHubEvent`, is the capability that unlocks authoritative observations:

- **Configured secret.** The verifier binds the secret at construction from
  validated application config
  (`GitHubWebhookVerifier(app.config["VOSCUS_GITHUB_WEBHOOK_SECRET"])`) — it never
  reads the environment itself, and there is no per-call secret parameter. A
  missing/empty secret raises `GitHubWebhookConfigurationError` (a configuration
  failure, distinct from signature failure). The secret never appears in `repr`,
  logs, or exceptions.
- **Factory-only construction.** `VerifiedGitHubEvent` can only be created by
  `verifier.verify()`; direct construction raises. The capability is
  **misuse-resistant, not cryptographically non-forgeable against arbitrary code
  in the same Python process** — the real security boundary is the authenticated
  ingress layer and trusted configuration. `evaluate_verified` checks the exact
  type, so subclasses cannot bypass the guard.
- **Raw-bytes binding.** The event stores the immutable verified `raw_body` and
  its `body_sha256`; the `payload` property parses the verified bytes fresh on
  every access, so the parsed mapping can never be substituted or mutated in
  place of the verified source.
- **What the signature covers.** The webhook body is cryptographically
  authenticated. `event_type` and `delivery_id` are transport metadata captured
  alongside the verified body but are **not** covered by GitHub's body signature;
  header integrity depends on the TLS-protected ingress path. Normalization
  performs best-effort event-type compatibility validation (a pull_request body
  presented as "push" fails required-field validation), but structurally similar
  event families (create vs delete) are not universally distinguishable this way.
- **Replay.** Signature verification proves body authenticity, **not freshness or
  uniqueness**. `VerifiedGitHubEvent.body_fingerprint`
  (`github:sha256:<digest>`) anchors the future route's bounded replay strategy:

  | Observation | Interpretation |
  |---|---|
  | same delivery ID + same digest | duplicate delivery |
  | same delivery ID + different digest | integrity conflict |
  | same digest + different delivery ID, inside window | probable replay |
  | same digest, outside window | not conclusively a replay |

  Replay mitigation must combine the verified-body digest, the delivery ID,
  receipt time, and a bounded deduplication window, scoped per webhook
  configuration/tenant/installation. `X-GitHub-Delivery` is unsigned and may only
  serve as an additional correlation identifier — never the sole uniqueness
  mechanism.
- **Body size.** The verifier rejects bodies above 25 MiB (a Voscus
  defense-in-depth limit) before any hashing or parsing. This cannot replace
  ingress-level request limits: the future HTTP route must enforce
  `MAX_CONTENT_LENGTH` while reading the body.
- **JSON handling.** Malformed JSON, invalid byte encoding, and excessive-nesting
  failures are normalized to a sanitized `InvalidGitHubEventError`; the body is
  never echoed into error messages.

## Evaluation

```text
webhook event
      ↓
GitHubWebhookVerifier.verify()          (authenticated path only)
      ↓
GitHubConnector.evaluate_preview() / evaluate_verified()
      ↓
normalize_event() → (Action, ConnectorObservation)
      ↓
evaluate_action(action, policy_set, observation, facts_source)   ← in-process
      ↓
EvaluationResult (canonical)
```

**GitHubConnector performs in-process normalization and evaluation. It does not
authenticate webhook signatures by itself** — `GitHubWebhookVerifier` does, and
only its `VerifiedGitHubEvent` output unlocks authoritative observations.

| API | Input | Observation | `facts_source` | Use |
|---|---|---|---|---|
| `evaluate_preview(event_type, payload, policy_set, *, delivery_id=None)` | unverified payload | **withheld** (`None`) | `unverified_input` | advisory only |
| `evaluate_verified(event, policy_set)` | `VerifiedGitHubEvent` | passed to engine | `connector_observed` | authenticated ingestion |

The honest preview guarantee: unverified evaluation withholds authoritative
connector observations, but the normalized `Action` remains low-trust input and
still affects structural safeguards (action-type escalation floors) and policy
evaluation. **Preview results must not be persisted as authenticated decisions.**

Both APIs return the canonical `EvaluationResult` (decision, triggered rules, risk
scores, canonical `SoftwareBlastRadius`, rich explanation, policy version, payload
scan stop reason, `facts_source`). Provenance is persisted end-to-end:
`persist_evaluation(action, evaluation, request_id)` reads `facts_source` from the
`EvaluationResult` itself, so the API response and the `decision_recorded` audit
metadata always agree — a contradictory record is structurally impossible.
Historical audit rows without the field remain readable.

Blast radius is derived by the core engine from `observation.files_changed` — the
connector adds no inference logic of its own; incomplete file lists expand the
affected set, never narrow it. User impact is always unknown in Phase 0
(`affected_users: null`); the connector never fabricates a count.

Dependency injection: the evaluator is injectable via the constructor
(`GitHubConnector(evaluator=...)`) for test determinism, defaulting to the
canonical `evaluate_action`. The injected evaluator's result is validated for type
and matching provenance. `policy_set` arrives per call, mirroring the route
pattern. A remote connector deployment may call the public API once connector/API
separation is needed — not implemented.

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
| `InvalidGitHubEventError` | Payload is not a mapping; malformed timestamp; bad `delivery_id`; oversized or non-JSON-object webhook body |
| `MissingGitHubFieldError` | Required field absent — message names the dotted path (e.g. `repository.full_name`), never dumps the payload |
| `GitHubEvaluationError` | A known engine failure during `evaluate_preview`/`evaluate_verified` (chained from the original; sanitized), or the injected evaluator broke its result/provenance contract. Unexpected errors propagate unwrapped |
| `GitHubSignatureVerificationError` | Webhook signature missing, malformed, or mismatched — one sanitized exception for all signature failures; never contains the secret, the supplied signature, or the body |
| `GitHubWebhookConfigurationError` | Webhook secret missing/empty — configuration failure, distinct from signature failure |
| `GitHubAuthenticationError` | Reserved for future authenticated enrichment |

---

## Current Limitations

- **No live API enrichment** — `VOSCUS_GITHUB_TOKEN` is stored but unused; PR file
  lists and sender roles require the authenticated GitHub API (deferred).
- **No precise user estimate** — user impact is reported as unknown
  (`affected_users: null`); a repository→services/users configuration mapping is
  future work. *Unknown user impact is represented as `None` rather than falsely
  reported as zero, but currently contributes the same numerical risk as a known
  count of zero.*
- **No HTTP connector client** — evaluation is in-process only; a remote connector
  deployment calling the public API is a future boundary.
- **Normalization alone does not prove webhook authenticity** — only
  `GitHubWebhookVerifier` does; `evaluate_preview` results are advisory and must
  not be persisted as authenticated decisions.
- **Webhook HTTP route** — served at `POST /webhooks/github` (see [../api.md](../api.md)):
  it verifies the signature, evaluates with the trusted observation, persists an
  audited `connector_observed` decision, and is idempotent for GitHub retries.
  A richer replay-window (body_fingerprint + receipt time + bounded dedup window)
  is a Phase 1 follow-up.
- **`files_changed_complete=False` always** — webhook commit data may be truncated.
- **No production inference** — `execution_scope` is always `"repository"`;
  deployment-tier mapping requires explicit configuration (future work).
- **Only 4 event types** — `push`, `pull_request`, `create`, `delete`. Not covered:
  `release`, `workflow_run`, `workflow_dispatch`, repository settings/permission
  events, and all other webhook families.
- **Fallback identity can collide** — rapid repeated create/delete of the same ref
  without `delivery_id`; production ingestion must pass the delivery header.
- **Payload file paths have zero engine influence** — only `ConnectorObservation`
  file fields feed blast-radius inference.
