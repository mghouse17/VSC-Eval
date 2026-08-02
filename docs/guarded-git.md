# Guarded Git

`voscus.guarded_git` is an optional guarded connector for typed staging,
`git commit`, and `git push`. Like `guarded_files` and `guarded_shell`, it
independently observes trusted facts, builds a canonical `Action` with a
`payload.requested` / `payload.observed` split, evaluates it against its **own**
policy (`policies/git.yaml`) via `evaluate_action`, mints a single-use capability,
executes with TOCTOU revalidation, and appends to the shared hash-chained audit
log. It introduces **no** new governance system and is driven end-to-end through
the shipped `AgentRuntime`.

Git is unusual among the connectors because it can rewrite history and push to
remote infrastructure. Guarded git therefore performs **repository-aware**
observation and — critically — detects force pushes, non-fast-forward / history
rewrites, and protected-branch pushes **independently**, never trusting the
caller's `--force` flag alone. It remains a **local** connector: the only network
touch is a bounded, read-only `git ls-remote` used to observe the true remote tip.

## Supported operations (Phase 3)

- staging exact bytes for 1-50 explicit, existing regular files
- `git commit` (including `--amend`)
- `git push` of **exactly one** branch update (`<src>:refs/heads/<dst>`)

Structurally rejected until a future phase implements their full semantics:
multiple ref updates, `--all`, `--mirror`, arbitrary raw refspecs, branch
deletion, tag updates/deletion, raw-URL remotes, and `--allow-empty`.

## Structured requests (no raw argv)

Requests are typed, and the executor builds a validated argv from them
(`shell=False`, fixed trusted `git`):

```python
GitCommitRequest(message="…", amend=False)

GitPushRequest(
    remote="origin",                 # a CONFIGURED remote NAME, never a raw URL
    updates=(GitPushUpdate(
        source_ref="feature",
        destination_ref="refs/heads/main",       # canonicalized
        caller_expected_remote_oid=None,          # force-with-lease expectation ONLY
    ),),
    force=False, force_with_lease=False, set_upstream=False,
)
```

## The governed run sequence

Through `AgentRuntime.execute(GitRuntimeConnector, request, context)`:

1. **Preflight** (`preflight.assess`) — structural, fail-closed gates that never
   reach policy: repository detected and not corrupt; the repository root is inside
   the workspace (else `RepositoryEscapeError`); HEAD is on a branch (else
   `DetachedHeadError`); the operation/flags are supported; refs/messages validate;
   staging paths are contained regular files; a normal commit has staged changes
   (else `NoStagedChangesError`); the remote
   name, sole effective push URL, protocol, and host are allowlisted; and local
   config cannot install URL rewrites, helpers, proxies, hooks, or protocol
   overrides.
2. **Observe** — independently derive the risk facts (below) into
   `payload.observed`, with `action_type = code_write`.
3. **Decide + persist** — `evaluate_action` against `git.yaml`, then
   `persist_evaluation` records the Action + Decision (+ escalation) atomically.
4. **Respect** — ALLOW/WARN execute; ESCALATE waits for a human approval
   (`ApprovalWaiter`); BLOCK aborts.
5. **Report + execute** — `ExecutionService` create → authorize → start, then the
   git-specific executor runs and verifies, then the terminal status is reported.

## Independent detection

**Stage** binds the current index digest and the exact SHA-256 and executable mode
of every selected file. It always requires operator approval. Execution writes
blobs with filters disabled, prepares the replacement index under Git's exclusive
`index.lock`, rechecks the original index digest, atomically installs it, and
verifies the staged bytes. Shell-based `git add` remains structurally denied.

**Commit** observes (from `git diff --cached --numstat`/`--name-status`,
sensitivity classification, config thresholds): files changed, added/deleted/
renamed, binary content, sensitive paths, large-commit, and `--amend` ⇒
`history_rewrite`.

**Push** models the destination as a canonical refspec and, for the update:

1. resolves the local **source** commit;
2. reads the true remote tip with a bounded, no-prompt `git ls-remote` →
   `observed_remote_oid`;
3. classifies via `merge-base --is-ancestor`: remote **is ancestor** ⇒
   fast-forward; **not ancestor** ⇒ `non_fast_forward`; **absent** ⇒ `new_branch`;
   unverifiable ⇒ `remote_unverified` (fail closed);
4. keeps three OIDs distinct so a caller value is never trusted as an observation:
   `observed_remote_oid` (trusted read), `approved_remote_oid` (what the capability
   binds to — set to the observed tip for **every** push), and
   `caller_expected_remote_oid` (the caller's force-with-lease expectation only).

A push **escalates** on any of: `force_intent` (an actual `--force`/
`--force-with-lease` in the built argv), observed `non_fast_forward`,
`protected_branch` (the canonical destination ref matches a configured protected
glob), `lease_unknown`, or `remote_unverified`.

**`--force-with-lease`** is validated independently, never downgraded to `--force`:
a matching `caller_expected_remote_oid` proceeds through assessment; a **mismatch**
is rejected (`PreflightStaleError`); an unverifiable/absent expectation escalates.

## Policy (`policies/git.yaml`, `target_system: "git"`)

- **ALLOW** — small commit / ordinary fast-forward feature-branch push (no rule
  matches).
- **WARN** — `large_commit`, `large_push`, `sensitive_files`, binary content,
  `new_branch`.
- **ESCALATE** — `protected_branch`, `force_intent`, `non_fast_forward`,
  `history_rewrite`, `lease_unknown`, `remote_unverified`.
- **BLOCK** — enforced structurally in preflight (corrupt/invalid repository,
  repository escape, unsupported operation, invalid arguments, empty commit, remote
  not configured, lease mismatch); not duplicated as unreachable policy rules.

## Execution guarantees

- **`shell=False`**, a fixed trusted `git` binary, validated argv, bounded output,
  a short timeout, `stdin=DEVNULL`, and **no credential prompts**
  (`GIT_TERMINAL_PROMPT=0`, no askpass, empty credential helper).
- **Transport isolation** — ambient `GIT_*` and askpass controls are removed;
  system/global Git config is disabled; the effective push URL is resolved before
  `ls-remote`; `ext::`, file/local paths, embedded HTTPS credentials, query/
  fragment redirects, unapproved protocols/hosts, multiple push URLs, URL
  rewrites, `core.sshCommand`, helpers, proxies, and protocol overrides fail
  closed. The same inspection runs again immediately before dispatch.
- **Controlled hooks (D13)** — git runs with an empty `core.hooksPath`, so no
  uncontrolled repository hook (pre-commit/commit-msg/pre-push) executes during a
  guarded operation.
- **Frozen commit execution** — before running, the executor re-runs preflight
  and requires both fingerprints to match. It materializes the approved tree into
  a private temporary index, verifies that index writes the approved tree, and
  creates the commit with `commit-tree`; the live index and working tree are never
  inputs. A file staged after revalidation remains staged but cannot enter the
  commit. Amend parent OIDs come from the immutable approved commit object and are
  included in the assessment fingerprint; replacement objects are disabled.
- **Atomic ref fencing** — the commit becomes visible only through
  `update-ref <branch> <new> <approved-old>`. A concurrent branch movement makes
  this compare-and-swap fail and is never overwritten. Hooks, filters, external
  diff/textconv, merge drivers, attributes, editors, and signing are not invoked
  by the plumbing path; related execution-capable repository config is rejected.
- **Push TOCTOU revalidation** — a push re-reads its source, effective remote
  configuration, and remote tip immediately before dispatch. The tip must still
  equal `approved_remote_oid`, and force-with-lease is revalidated.
- **Post-execution verification** — a commit is confirmed by HEAD advancing, the
  new tree equalling the approved staged tree, and the parent relationship matching
  (an `--amend` keeps the replaced commit's parents); a push is confirmed by the
  remote ref reaching the pushed commit.
- **Consume-after-claim (R3)** — a single-use capability is **consumed on every
  path after a successful claim** (stale revalidation, git failure, verification
  failure, or a post-launch audit failure), so an uncertain or partial operation
  can never be replayed.

## Audit linkage

Migration `012` adds seven event types (`guarded_git_preflight_rejected`,
`guarded_git_evaluated`, `guarded_git_blocked`,
`guarded_git_authorization_required`, `guarded_git_execution_started`,
`guarded_git_executed`, `guarded_git_failed`) via the established table-recreate
widening — no new hashed column. Each git op records request/action/decision/
approval/execution/capability ids plus repository identity, HEAD-before/after,
branch, remote, and operation, so traversal decision → approval → execution → git
operation stays unambiguous and `verify_audit_chain` stays valid.

## Configuration

`GuardedGitConfig` wraps a `GuardedFilesystemConfig` (workspace containment + path/
sensitivity reuse) and adds `VOSCUS_GIT_*`: policy path, `protected_branches`
(canonical refs, glob-matched; default `refs/heads/main,refs/heads/master`),
`remote_names` allowlist, `remote_protocols` (default `https,ssh`), required
`remote_hosts` exact/wildcard allowlist, `ls-remote`/command timeouts, output cap,
large-commit / large-push thresholds, server-owned commit author name/email, and
capability TTLs. Repository `user.name`/`user.email` never select the guarded
commit identity. Production never
enables local remotes; an empty host allowlist makes network pushes fail closed.
Enabled by `VOSCUS_WORKSPACE_ROOT`;
`from_config` fails closed (`CapabilityUnavailableError`) when the workspace is
unset. Git handles no secrets, so there is no HMAC key or environment allowlist.

## Failure vocabulary

`GuardedGitError(ValueError)` with stable `code`s: `not_a_repository`,
`corrupt_repository`, `repository_escape`, `detached_head`,
`unsupported_git_operation`, `invalid_git_argument`, `no_staged_changes`,
`remote_unverified`, `remote_not_configured`, `unsafe_remote`,
`unsafe_git_configuration`, `operation_blocked`,
`authorization_required`, `authorization_mismatch`, `authorization_expired`,
`authorization_already_used`, `preflight_stale`, `capability_unavailable`,
`execution_failed`. Through the runtime, an escalated approval that is rejected/
expired/cancelled/timed-out surfaces the corresponding `agent_runtime` error.

## Demo

```
python examples/guarded_git_demo.py
```

Over a temporary work repo + local bare `origin`: a normal commit (ALLOW), a
feature-branch push (WARN), a **force push to protected `main` that escalates and
is rejected** (never executes; remote `main` unchanged), and an approved push to
`main` (executes). It prints the decision/approval/execution ids and confirms the
audit chain is valid — four decisions but three executions.

## Limitations

- In-process only; commit and push only (merge/rebase/checkout/reset/tag/… are
  future phases).
- One branch update per push; deletions, tags, `--all`/`--mirror`, and raw-URL
  remotes are structurally rejected.
- The remote check is a bounded `git ls-remote`; if the remote cannot be verified
  the operation fails closed to ESCALATE.
