# Guarded Filesystem Wrappers

The guarded filesystem capability (`voscus.guarded_files`) mediates every
filesystem action an agent or connector performs — `read`, `write`, `delete`,
`mkdir`, `rename`, `move` — through the canonical Voscus policy/decision pipeline
and the tamper-evident audit chain. It is an **optional, in-process** capability:
Voscus Core starts fine without it, and it fails closed when enabled without a
valid workspace.

## Threat model

Agents are untrusted. The capability prevents an agent from:

- accessing paths outside the configured workspace root;
- escaping the workspace via `../` traversal, absolute paths, symbolic links,
  alternate representations, or a rename/move whose destination is outside;
- reading credential/secret files (exfiltration);
- silently overwriting or deleting sensitive or Git-tracked files;
- performing recursive or irreversible changes without explicit authorization;
- racing a non-overwriting rename into a clobber;
- replaying a previously granted authorization.

Only the guarded executor mutates the filesystem, and only after a fresh
revalidation confirms the authorized fingerprints still hold.

## Lifecycle

```
request (untrusted intent)
  → structural preflight  (workspace containment, symlink/special-file rejection,
                           .git/.voscus protection, credential-read block, ...)
  → canonical Action + ConnectorObservation (trusted, independently observed)
  → evaluate_action(...)  (policy → risk → blast-radius → decision)
  → decision branch: ALLOW/WARN → execute · ESCALATE → approval · BLOCK → refuse
  → execution capability bound to two fingerprints (single-use, expiring)
  → executor: revalidate → claim → journal-audit → atomic mutation → recovery
  → hash-chained audit (every stage, including rejections)
```

The preflight is **side-effect free** (it inspects metadata and Git state only,
never creating the `.voscus` state dirs). Only `executor.py` mutates the
filesystem.

## Decision semantics

Voscus's four-valued vocabulary is reused unchanged:

| decision   | behavior                                                        |
|------------|-----------------------------------------------------------------|
| `ALLOW`    | execute automatically                                           |
| `WARN`     | execute automatically; warnings are returned and audited        |
| `ESCALATE` | do **not** execute; a trusted approver must issue a capability   |
| `BLOCK`    | never execute                                                   |

`action_type` is selected from *observed* destructiveness (not agent claims), so
harmless operations avoid the engine's unconditional `data_mutate → ESCALATE`
floor while destructive/tracked/sensitive/git-unknown mutations inherit it:

| operation   | condition                                                | action_type   |
|-------------|-----------------------------------------------------------|---------------|
| read        | any                                                       | `data_access` |
| write       | new, non-sensitive                                        | `code_write`  |
| write       | overwrite / tracked / sensitive / git-status-unknown      | `data_mutate` |
| mkdir       | any                                                       | `code_write`  |
| delete      | any                                                       | `data_mutate` |
| rename/move | non-overwriting, untracked, non-sensitive, git-known      | `code_write`  |
| rename/move | overwrite / tracked / sensitive / git-status-unknown      | `data_mutate` |

## Workspace containment

Containment is decided on fully-resolved, case-normalized paths with
`Path.relative_to` — never a string prefix (so `/workspace2` is not accepted as
inside `/workspace`). Non-existent destinations are resolved by walking to the
closest existing ancestor with `realpath` and re-joining the remaining
components, so a symlinked parent cannot redirect the operation.

## Symlink and special-file handling

Phase 1 **rejects** symlinks: a target that is a symlink, an existing
intermediate component that is a symlink, or a symlink entry within a recursive
source tree causes a structural rejection. Special files (sockets, FIFOs,
devices) are rejected. `VOSCUS_FILES_ALLOW_SYMLINKS` is reserved and has no
effect this phase. Hard links are detected (`st_nlink > 1`) for regular files and
surfaced as a signal; directory link counts are filesystem-dependent and not
used.

## Git-tracked file handling

Git is invoked with `subprocess.run` and argument arrays (never `shell=True`),
always placing `--` before path arguments. Source and destination Git state are
tracked **independently** (`source_git_*`, `destination_git_*`,
`tracked_descendant_count`). An unknown Git state (git missing, timeout, or an
unexpected error) is never treated as "untracked and safe" — any *mutation* with
unknown Git status is classified `data_mutate` and therefore escalates.

## Sensitive-path classification

One centralized classifier assigns a category: `credential`, `private_key`,
`auth_config`, `policy`, `audit`, `database`, `version_control`, `voscus_state`.
Only the secret-implying categories (`credential`, `private_key`, `auth_config`)
map to the connector-observation `secrets_detected` signal and **block reads**.
The rest are protected structurally and via policy but are never labelled a
"detected secret". `.git/` mutation and any `.voscus/` access are structural
blocks.

## Reversibility and recovery

Each operation is classified `FULLY_REVERSIBLE`, `REVERSIBLE_WITH_BACKUP`,
`PARTIALLY_REVERSIBLE`, `IRREVERSIBLE`, or `UNKNOWN`. Destructive operations
capture recovery state under the protected `.voscus/` directory before mutating:

| operation                      | recovery                                         |
|--------------------------------|--------------------------------------------------|
| new file write                 | inverse delete                                   |
| overwrite existing file        | prior bytes + mode → `.voscus/backups/<id>/`      |
| empty-dir mkdir                | inverse rmdir                                    |
| file / directory delete        | atomic rename → `.voscus/quarantine/<id>/`        |
| rename/move without overwrite  | inverse rename                                   |
| rename/move over existing dest | quarantine destination first, then move          |
| cross-device (EXDEV)           | **rejected** (`operation_not_reversible`)        |

Recovery directories use server-generated UUID names, are created with
`os.mkdir(mode=0o700)` exclusively (never reused), have their protected roots
verified non-symlink, and store the original relative path in `metadata.json`
(so long nested paths do not overflow Windows `MAX_PATH`).

## Affected-file counting

Directory traversal uses `os.scandir` and never follows symlinks. The count is
`direct_path_count + descendant_file_count + descendant_directory_count`, capped
at `VOSCUS_FILES_MAX_IMPACT_ENTRIES`; a truncated traversal is a structural block
(never assumed small). `mkdir create_parents=True` enumerates every missing
parent into `directories_to_create`, which counts toward the total and is bound
into the fingerprints.

## Authorization

Every execution requires a single-use, expiring `FilesystemExecutionCapability`.
It binds two SHA-256 fingerprints:

- **request fingerprint** — operation, resolved source/destination, overwrite,
  recursive, create_parents, the exact `directories_to_create`, and the write
  content hash;
- **assessment fingerprint** — the security-relevant observed state (type-aware
  identity, split Git state, sensitivity, impact, reversibility).

ALLOW/WARN mint an engine-issued capability internally. ESCALATE raises
`AuthorizationRequiredError` carrying the **persisted** `approval_id`; an
approver-issued capability is minted only from a `ConsumedApproval`, which only
a committed consumption of that record can produce. The executor refuses to run
unless both fingerprints re-match a freshly recomputed preflight, the capability
is unexpired, and it is still unclaimed. Capabilities are consumed atomically
(`issued → claimed → consumed`) under a lock.

There is no `authorize()` method and no `capability=` argument (audit Gate 1
items 1-2). Both were bypasses: `authorize(approver=...)` minted authority from
an identity the caller chose, so an agent could approve its own escalation, and
`capability=` jumped straight to the executor, skipping preflight, policy and
audit. Removing them is what makes the boundary non-bypassable rather than
merely policed.

## Audit

Every attempt produces a hash-chained `audit_log` row through the existing
`append_audit_event`, using the event types added by migration
`010_audit_guarded_fs_events.sql`:

`guarded_fs_preflight_rejected`, `guarded_fs_evaluated`, `guarded_fs_blocked`,
`guarded_fs_authorization_required`, `guarded_fs_execution_started`,
`guarded_fs_executed`, `guarded_fs_failed`.

`execution_started` is committed **before** the mutation; the terminal event is
committed after. Audit metadata never contains file contents, secret values,
private keys, tokens, or raw sensitive payloads (reads record only size, hash,
and encoding).

## Configuration

| variable                                | default                     | meaning                                  |
|-----------------------------------------|-----------------------------|------------------------------------------|
| `VOSCUS_WORKSPACE_ROOT`                 | *(unset ⇒ unavailable)*     | absolute workspace root                  |
| `VOSCUS_FILES_POLICY_PATH`              | `policies/filesystem.yaml`  | dedicated filesystem policy              |
| `VOSCUS_FILES_MAX_READ_BYTES`           | `10485760`                  | max read size                            |
| `VOSCUS_FILES_MAX_WRITE_BYTES`          | `10485760`                  | max write size                           |
| `VOSCUS_FILES_MAX_HASH_BYTES`           | `104857600`                 | max preflight hash size                  |
| `VOSCUS_FILES_MAX_IMPACT_ENTRIES`       | `10000`                     | impact traversal cap (fail closed)       |
| `VOSCUS_FILES_ALLOW_SYMLINKS`           | `false`                     | reserved; symlinks rejected this phase   |
| `VOSCUS_FILES_BACKUP_ENABLED`           | `true`                      | capture backups on overwrite             |
| `VOSCUS_FILES_QUARANTINE_ENABLED`       | `true`                      | quarantine on delete/overwrite-move      |
| `VOSCUS_FILES_PROTECTED_PATHS`          | *(empty)*                   | extra protected prefixes                 |
| `VOSCUS_FILES_CAPABILITY_TTL_SECONDS`   | `300`                       | default capability TTL                   |
| `VOSCUS_FILES_MAX_CAPABILITY_TTL_SECONDS` | `1800`                    | max capability TTL                       |

## Failure codes

`workspace_escape`, `symlink_escape`, `path_not_found`, `path_already_exists`,
`invalid_path_type`, `special_file`, `sensitive_path`, `credential_read_blocked`,
`workspace_root_protected`, `git_state_unknown`, `overwrite_not_authorized`,
`recursive_operation_not_authorized`, `impact_limit_exceeded`, `invalid_request`,
`operation_blocked`, `authorization_required`, `authorization_mismatch`,
`authorization_expired`, `authorization_already_used`, `preflight_stale`,
`operation_not_reversible`, `cross_device_move`, `capability_unavailable`,
`execution_failed`. Public error messages are sanitized and never echo path text
or secret values.

## API example

```python
from voscus.db.store import connect_db, initialize_db
from voscus.guarded_files import GuardedFilesystem, ActorIdentity, AuthorizationRequiredError

conn = connect_db("data/voscus.db"); initialize_db(conn)
gfs = GuardedFilesystem(conn)                      # VOSCUS_WORKSPACE_ROOT must be set
actor = ActorIdentity(actor_type="agent", actor_id="agent-1")

gfs.read("src/example.py", actor=actor, operation_key="read-example")
gfs.write("src/new.py", "print(1)\n", actor=actor,
          operation_key="create-new")

try:
    gfs.write("src/example.py", "changed\n", actor=actor, overwrite=True,
              operation_key="overwrite-example")
except AuthorizationRequiredError as exc:           # overwrite → ESCALATE
    # exc.approval_id names a PERSISTED escalation. An operator resolves it
    # through the authenticated approvals API (PATCH /approvals/<id>) — the
    # caller cannot approve it, and nothing here can manufacture an approver.
    # Once approved, re-invoke the SAME operation with that id:
    gfs.write("src/example.py", "changed\n", actor=actor, overwrite=True,
              operation_key="overwrite-example",
              approval_id=exc.approval_id)
```

The resumed call is re-assessed and re-evaluated from scratch — a BLOCK now
still blocks — and it must be the *same* operation: a different path, different
content, or state that moved since the escalation raises
`ApprovalBindingMismatchError` rather than executing. The approval is spent
exactly once, in the same transaction that claims the execution.
`operation_key` is mandatory and caller-owned: reuse it for a retry or approval
resume; reusing it with different intent raises an idempotency conflict.

## Limitations

- **TOCTOU / dual write.** The filesystem mutation and the audit insert are a
  dual write, not one transaction. `execution_started` is committed before the
  mutation and an internal `AuditOutcome` distinguishes the reconciliation states
  (`mutation_succeeded_audit_failed`, `mutation_state_unknown`, …). A residual
  window remains between the final revalidation and the atomic mutation.
- **Platform paths.** Case-insensitivity is handled with `normcase`; device/inode
  identity is best-effort where the platform provides stable values.
- **Git availability.** If git is unavailable, mutations of possibly-tracked
  paths escalate rather than proceed.
- **Cross-device moves** are rejected (no copy+delete fallback).
- **Symlinks / special files** are rejected this phase.
- **Atomic no-replace directory rename** requires `renameat2(RENAME_NOREPLACE)`
  on Linux (glibc ≥ 2.28) or Windows semantics; where unavailable the directory
  rename is refused rather than risking a clobber.
- **Permissions.** File mode is preserved on overwrite; POSIX ownership/ACLs are
  not preserved.
- **Backup retention.** Backups/quarantine accumulate under `.voscus/`; pruning
  is out of scope.
- **Authorizations are process-local** and single-use; they do not survive a
  restart, and persistent replay tracking is out of scope.
