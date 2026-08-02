# Guarded Shell Wrapper

The guarded shell capability (`voscus.guarded_shell`) mediates execution of
external programs through the canonical Voscus policy/decision pipeline and the
tamper-evident audit chain. It is an **optional, in-process** capability built on
the same architecture as the guarded filesystem, and it reuses the shared
execution-capability mechanism (`voscus.capabilities`) and the guarded-filesystem
path/Git/sensitivity assessors.

## Threat model

Agents are untrusted. The capability prevents an agent from:

- escalating privilege (`sudo`, `su`, `doas`, `runas`, `pkexec`, or running while
  root/administrator);
- hiding behavior through a shell (`bash -c`) or interpreter inline code
  (`python -c`, `node -e`) or an interactive REPL;
- escaping the workspace (working directory or declared paths);
- mutating `.git`/`.voscus` protected state;
- bypassing guarded Git with branch, checkout, reset, rebase, merge, tag,
  staging, commit, push, or any unknown Git subcommand;
- leaking credentials via arguments, environment, stdin, or command output;
- injecting loader/resolution environment variables (`LD_PRELOAD`, `PATH`, …);
- running unknown/untrusted executables without approval;
- replaying a used authorization;
- running unbounded (wall-clock/idle timeout, output bounds, process-tree kill).

Shell effects are **irreversible** — there is no rollback. The guarantees are
*pre-execution*: governance, immutable fingerprint binding, and an
`execution_started` audit committed before the process is spawned.

## Interface (argv-only, `shell=False`)

```python
GuardedShell(conn).run(
    executable, arguments, *, actor, operation_key,
    working_directory=".", environment=None, timeout_seconds=None,
    declared_paths=(), declared_network=NetworkDeclaration(),
    stdin_policy=StdinPolicy(), approval_id=None,
)
```

`operation_key` is caller-owned and must be reused for retries and approval
resumption. `approval_id` resumes a command that previously escalated; there is no
`capability=` argument (see below).

There is **no raw command-string parameter**. Literal shell metacharacters in
ordinary argv elements (`["git","grep","feature/*"]`) are passed through verbatim
under `shell=False`; they are **not** treated as shell syntax. Shell detection is
executable/mode-based, never character-based.

## Executable trust

The executable is resolved once (using the server's base environment — a
requested `PATH` never changes resolution), canonicalized, and hashed (within
`VOSCUS_SHELL_MAX_HASH_BYTES`). Trust is established only by a **canonical
absolute path** in the allowlist, optionally pinned to a SHA-256 — a **basename
never establishes trust**. In-workspace executables default to ESCALATE unless
hash-pinned. The executable is re-resolved and rehashed immediately before spawn.

## Interpreter modes

Interpreter commands are classified: `script_file` / `module` → **ESCALATE**
(the script path + content hash are bound into both fingerprints);
`inline_code` (`-c`/`-e`) / `interactive` / `shell_command` (`-c`, `/c`,
`-Command`) → **BLOCK**. Benign info flags (`--version`, `--help`) are not
interpreter execution.

## Git boundary

The shell facade is not a second Git API. After resolving the executable to its
canonical path, preflight structurally rejects every directly requested Git CLI
invocation. This
includes branch, checkout/switch, reset, rebase, merge, tag, all staging/index
commands, commit, fetch/pull/push, aliases, and mutation-capable plumbing. It also
includes apparent inspections: Git configuration can activate external helpers,
and commands such as status can perform optional index refreshes, so a durable
read-only exception cannot be inferred from argv alone.

These failures use `git_shell_mutation_denied` and occur before normalization,
policy evaluation, approval creation, or subprocess launch. Commit and push are
available only through the typed guarded Git facade/API. Other meaningful Git
mutations are intentionally unsupported until they receive their own structured,
observed, idempotent contracts.

## Environment

The child environment is built from `VOSCUS_SHELL_ENV_ALLOWLIST` plus preflight-
classified request overrides — never inherited `os.environ`. Dangerous
loader/resolution variables are structurally **blocked**. Secret values (by name
or flag) are represented only by a keyed `HMAC(VOSCUS_SHELL_HMAC_KEY, value)`
binding — never stored, logged, or plain-hashed; audit records only
`secret_present`, secret env names, and secret argv indexes. The HMAC key must be
≥ 32 bytes, stable across restarts, and is never emitted.

## stdin

Only `DEVNULL`, bounded immutable bytes, or bounded immutable UTF-8 text are
accepted (size-capped by `VOSCUS_SHELL_MAX_STDIN_BYTES`). The stdin content hash
(or a secret HMAC binding) enters both fingerprints. Interactive/inherited stdin
is rejected.

## Fingerprints and authorization

Two SHA-256 fingerprints bind the operation: a **request fingerprint** (intent +
resolved executable + redacted argv + env digest + secret bindings + stdin
binding + declared network/paths) and an **assessment fingerprint** (executable
identity/hash/trust, interpreter mode, working-dir + Git state, declared-path
facts, privilege, network). Every execution requires a single-use, expiring
`ShellExecutionCapability`. ALLOW/WARN mint one internally; ESCALATE raises
`AuthorizationRequiredError` carrying the **persisted** `approval_id`, which an
operator resolves through the authenticated approvals API. The caller then
re-invokes the same command with `approval_id=`, and an approver capability is
minted only from that committed consumption. The executor claims the capability,
then re-runs preflight and rejects if either fingerprint changed
(`preflight_stale` / `authorization_mismatch`).

There is no `authorize()` method and no `capability=` argument (audit Gate 1
items 1-2): the first minted authority from a caller-chosen identity, letting an
agent approve its own escalation; the second skipped preflight, policy and audit
for anyone holding a capability object.

## Execution, containment, output

`execution_started` (with full reconciliation metadata, no secrets) is committed
**before** the spawn. The process runs `shell=False` in an isolated process group
with a bounded, deadlock-safe concurrent stdout/stderr drain (retaining up to
`VOSCUS_SHELL_MAX_OUTPUT_BYTES` per stream, continuing to drain after
truncation), a wall-clock timeout, and an idle timeout. On timeout the process
tree is terminated and verified: **POSIX** via `killpg` (SIGTERM→SIGKILL) with a
liveness check (`termination_verified`); **Windows** best-effort via `taskkill /T`
(`termination_best_effort`) unless a Job Object is available. Output summaries are
secret-redacted; only summary + SHA-256 + byte/line counts + truncation are
stored, never raw or unbounded output.

## Filesystem / network drift

Before and after execution, declared paths + Git-tracked files + a **bounded,
no-follow working-directory manifest** are snapshotted and diffed. The result
reports `drift_detected`, `drift_coverage` (`complete`/`tracked_plus_manifest`/
`declared_only`/`partial`/`unknown`), `drift_truncated`, and changed paths —
including new/deleted untracked files within coverage. The manifest never follows
symlinks, skips special files, and excludes `.voscus`/`.git`/venvs/caches/build
dirs (downgrading coverage). Audit wording is *"no drift observed within assessed
coverage"*. Network use is **declared-only** (`observed="unknown"`); it is not
independently observed this phase.

## Decision behavior

| decision | examples |
|----------|----------|
| **ALLOW** | trusted, hash-verified executable; read-only inspection; no network/mutation/interpreter/sensitive inputs |
| **WARN** | trusted build/test/lint/format; workspace-local; no network/tracked/sensitive |
| **ESCALATE** | untrusted-but-resolvable executable; script/module execution; declared network; declared filesystem interaction; Git-tracked/sensitive; secrets present |
| **BLOCK** (structural, pre-policy) | raw shell strings; shell/inline/interactive interpreter; privilege escalation; workspace escape; `.git`/`.voscus` mutation; any Git CLI invocation; catastrophic destructive command; dangerous env loader; invalid stdin; missing executable; untrusted executable when `require_allowlisted` |

## Audit

Seven canonical hash-chained event types (migration 011):
`guarded_shell_preflight_rejected`, `guarded_shell_evaluated`,
`guarded_shell_blocked`, `guarded_shell_authorization_required`,
`guarded_shell_execution_started`, `guarded_shell_executed`,
`guarded_shell_failed`. **Timeout is represented via `guarded_shell_failed`
metadata**, not a separate event. Audit metadata never contains command output,
secret values, environment values, or raw argv/stdin.

## Configuration

`VOSCUS_WORKSPACE_ROOT` (shared with guarded files), `VOSCUS_SHELL_POLICY_PATH`,
`VOSCUS_SHELL_ALLOWED_EXECUTABLES` (`path[=sha256]`, comma-separated),
`VOSCUS_SHELL_REQUIRE_ALLOWLISTED`, `VOSCUS_SHELL_ALLOW_ROOT`,
`VOSCUS_SHELL_DEFAULT_TIMEOUT_SECONDS`, `VOSCUS_SHELL_MAX_TIMEOUT_SECONDS`,
`VOSCUS_SHELL_IDLE_TIMEOUT_SECONDS`, `VOSCUS_SHELL_MAX_OUTPUT_BYTES`,
`VOSCUS_SHELL_MAX_STDIN_BYTES`, `VOSCUS_SHELL_ENV_ALLOWLIST`,
`VOSCUS_SHELL_MAX_HASH_BYTES`, `VOSCUS_SHELL_MAX_DRIFT_ENTRIES`,
`VOSCUS_SHELL_CAPABILITY_TTL_SECONDS`, `VOSCUS_SHELL_MAX_CAPABILITY_TTL_SECONDS`,
`VOSCUS_SHELL_HMAC_KEY`. The capability is optional and fails closed
(`CapabilityUnavailableError`) without a workspace root or a valid HMAC key.

## Failure codes

`unsupported_shell_behavior`, `interpreter_mode_blocked`, `privilege_denied`,
`executable_not_found`, `executable_untrusted`, `workspace_escape`,
`sensitive_path`, `dangerous_environment`, `invalid_stdin`, `destructive_command`,
`git_shell_mutation_denied`,
`timeout`, `output_limit_exceeded`, `preflight_stale`, `termination_unverified`,
`operation_blocked`, `capability_unavailable`, `execution_failed`,
`authorization_required`, `authorization_mismatch`, `authorization_expired`,
`authorization_already_used`. Public messages are sanitized (no paths, secrets,
or output).

## Limitations

- **Irreversible** — command effects cannot be rolled back; the guarantee is
  pre-execution governance + started-audit-before-spawn.
- **Network is declared-only** — not independently observed.
- **Filesystem drift is bounded** — coverage is reported honestly; a partial or
  excluded observation never implies "no side effects".
- **Windows process-tree termination is best-effort** without a Job Object.
- **Dual write** — the filesystem/process action and the audit insert are not one
  transaction; a terminal-audit failure is recorded (`terminal_audit_failed`) and
  reconciled from the started event.
- **Capabilities are process-local**, single-use, and do not survive restarts.
- **Interpreter inline/interactive/shell modes are blocked** this phase;
  policy-gated shell mode is a future extension.
