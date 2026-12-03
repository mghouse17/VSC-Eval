# Deployment (Docker & Docker Compose)

Voscus Core ships a single-container deployment for local development and
single-instance use: a `python:3.12-slim` image running gunicorn with one
worker, plus a Compose file that wires up persistent SQLite storage and a
read-only policy mount.

> Voscus currently requires single-worker deployment. Horizontal scaling
> requires coordinated policy distribution and a database architecture
> that supports multiple application processes.

---

## Start and stop

```bash
docker compose up --build      # build + start (foreground)
docker compose up -d --build   # build + start (detached)
docker compose down            # stop and remove the container
```

The base Compose file is a local administration/development topology. It does
not claim to contain an untrusted agent, and it leaves `VOSCUS_PHASE1_ENFORCEMENT`
unset, so it is **nonconforming** by construction rather than by oversight.

Phase 1 enforcement deployments must also load `docker-compose.containment.yml`,
which sets `VOSCUS_PHASE1_ENFORCEMENT: "true"` on `voscus`,
`voscus-provider-gateway` and `voscus-git-transport`. That is what turns the gate
on: those services then refuse to start unless each holds exactly its own
file-backed credentials. It is deliberately **not** set on the router (nginx),
the agent sandbox (SDK only), or the reconciler (which runs outside `create_app`,
so the flag would be inert) — and
`scripts/validate_phase1_containment.py` rejects the topology if it appears
there, or if it is missing, empty or false on the three backends.

## Phase 1 containment boundary

The containment overlay separates an untrusted agent, provider-credential-free
workspace executor, Git-only transport, and credentialed provider gateway at
Docker's process, mount, credential, route, and network boundaries:

```text
contained agent -- agent_control --> route-only proxy -- broker_mesh --> workspace executor
      |                                    |                              +-- workspace/shell HMAC
      |                                    +---------------------------> Git transport
      |                                    |                              +-- workspace/Git token
      |                                    |                              +-- provider_egress
      |                                    +---------------------------> provider gateway
      |                                                                   +-- GitHub API token
      |                                                                   +-- provider_egress
      +-- no backend network, mounts, Git, or provider/operator credentials
```

The agent image contains only `voscus_sdk`, `httpx`, and the executable negative
probe. It has a read-only root filesystem, a small no-exec `/tmp`, all Linux
capabilities dropped, `no-new-privileges`, and CPU/memory/PID bounds. Arbitrary
agent subprocesses remain confined to that disposable container: the protected
workspace and database are not mounted and Git is not installed.

The agent joins only the internal `agent_control` network. An uncredentialed,
read-only nginx proxy is the sole member of both `agent_control` and the internal
`broker_mesh`; the agent cannot resolve or connect directly to either backend.
The proxy sends `/github/operations`, `/recovery/*`, and `/approvals*` to the
provider role and exactly `/git/operations` to the Git transport; all other API
paths go to the workspace/control role. The overlay removes the base workspace
service's host port and publishes only this
proxy on loopback, so local operators cannot bypass the same route split.

`VOSCUS_SERVICE_ROLE` is enforced by application startup and route registration.
`workspace_executor` refuses any GitHub token and registers no Git or
GitHub/recovery routes. `provider_gateway` refuses any workspace and registers
only health, GitHub, recovery, webhook, and approval routes—there is no filesystem, shell,
Git, decision, or lifecycle execution surface in that process. The provider
gateway receives only the GitHub API token. `git_transport_executor` registers
only health and the typed Git route; it mounts the workspace and a distinct,
scoped HTTPS Git token but has no filesystem, shell, approval, admin, decision,
or GitHub API route. The workspace executor alone receives the shell HMAC secret.
Git metadata is a separate volume mounted read-only at `/workspace/.git` in the
generic workspace/shell role and read-write only in the Git transport, preventing
shell children from directly staging, committing, or rewriting refs.
Backend roles receive only one-way SHA-256 agent/operator authentication
verifiers, not the corresponding reusable credentials, and use the same SQLite
volume. The reconciler uses
`network_mode: none`.

### Secret files

The containment overlay fails Compose interpolation unless these host files are
provided. Keep them outside the repository with owner-only permissions:

The underlying agent and operator keys must be independently generated,
high-entropy API credentials; SHA-256 verifiers are not password hashes and do
not make human-memorable passwords safe.

| Environment variable | File content |
|---|---|
| `VOSCUS_AGENT_KEYS_SECRET_FILE` | `agent_id=sha256:<SHA-256-of-broker-key>` verifier mapping consumed by Voscus |
| `VOSCUS_AGENT_API_KEY_SECRET_FILE` | the matching broker API key only, mounted into the agent |
| `VOSCUS_OPERATOR_KEYS_SECRET_FILE` | `operator_id=sha256:<SHA-256-of-operator-key>` verifier mappings; never the reusable operator key |
| `VOSCUS_GITHUB_TOKEN_SECRET_FILE` | scoped GitHub token, provider gateway only |
| `VOSCUS_GIT_HTTPS_TOKEN_SECRET_FILE` | separate least-privilege HTTPS push token, Git transport only |
| `VOSCUS_SHELL_HMAC_KEY_SECRET_FILE` | stable random value of at least 32 bytes, workspace executor only |
| `VOSCUS_CURSOR_SIGNING_KEY_SECRET_FILE` | stable random value of at least 32 bytes, signs list pagination cursors; must be identical across all workers |

The application accepts the corresponding `VOSCUS_*_FILE` variables and rejects
ambiguous direct-value-plus-file configuration, relative paths, symlinks,
non-regular files, oversized files, invalid UTF-8, and NUL values. Docker mounts
only the declared secret into each service. A verifier file cannot itself
authenticate: presenting its `sha256:...` text is rejected. Reusable credentials
are not embedded in an image or placed in a service environment.

Also set `VOSCUS_GITHUB_ALLOWED_REPOSITORIES` to the exact comma-separated
`owner/repository` allowlist. Then start the enforcing topology:

```bash
docker compose \
  -f docker-compose.yml \
  -f docker-compose.containment.yml \
  --profile containment \
  up --build
```

For local development, keep using the two-file command above: it builds the
checkout and preserves the project-prefixed image names used by ordinary local
work. To prove a release candidate against the published artifacts, authenticate
to GHCR and add the immutable image overlay last:

```bash
echo "$GHCR_TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin
VOSCUS_USE_RELEASE_IMAGES=1 pytest \
  tests/test_containment_boundary.py \
  tests/test_control_plane_outage.py \
  -m docker -vv
```

`docker-compose.release-images.yml` preserves every service name, network,
mount, secret, role and security setting from the effective containment
topology. It only removes local `build` definitions and selects the reviewed
backend, agent and mirrored nginx artifacts by registry digest. The outage fixture sink
remains a test-only local build and is never promoted as a production image.

The `docker-containment` CI job enables this mode for pushes and same-repository
pull requests, grants only `packages: read`, and authenticates with the
job-scoped `GITHUB_TOKEN`. Pull requests from forks receive neither the package
login nor exact-image mode; they run the same required proof through the local
build path. A trusted post-merge run is therefore the authoritative exact-image
proof for private packages.

Digest pinning establishes immutable artifact identity. The separate
`sign-release-images.yml` workflow is the only declared signer: from protected
`master`, it uses GitHub OIDC for keyless Cosign signatures, signs all three
references in `config/phase1_release_images.json`, immediately verifies the
exact workflow identity and issuer, and retains the verifier output for 90 days.
The workflow must actually complete before the signature gate can be verified;
configuration alone is not a signature. Admission enforcement remains a
deployment gate until a real controller-backed target exists.

The selected hosted target is AWS ECS/Fargate. `infra/aws/admission-hook.yml`
installs an enabled CloudFormation Lambda Hook in `FAIL` mode for every ECS task
definition create/update, and `config/phase1_aws_admission.json` binds each
hosted service name to its exact signed GHCR digest. The hook rejects tags,
wrong digests, unknown or forbidden services, sidecars, malformed requests and
internal failures. It becomes a security boundary only when workload identities
are also denied direct ECS task-definition/service mutation and can deploy only
through the reviewed CloudFormation role. See `infra/aws/README.md` for the
bootstrap and live negative-evidence procedure.

This is repository-ready infrastructure, not evidence that an AWS account is
already protected. The first hosted workload also remains blocked on native
PostgreSQL support: RDS is an application migration, and EFS must never be used
as a network filesystem for the current SQLite database.

`voscus-agent-sandbox` runs `scripts/containment_probe.py`. It exits successfully
only if an authenticated typed-SDK session lifecycle reaches the broker through the
router while direct backend connections, workspace/database/policy mounts, provider
and operator credentials, Git, writable container root, and direct GitHub egress are
unavailable. The Docker regression also executes inside each trusted role to prove
that forbidden routes are not registered, the workspace role cannot write Git
metadata, only the Git role can write the separate `.git` volume, and each role sees
exactly its declared secret files.

CI runs this as a separate mandatory `docker-containment` job after requiring both
the Docker daemon and Compose. The ordinary test job explicitly excludes Docker
tests, so a missing daemon cannot turn the release-boundary job into a successful
skip. The equivalent release-runner command is:

```bash
pytest tests/test_containment_boundary.py -m docker -vv
```

The separate `phase1-release-evidence` job depends on both `lint-test-build` and
`docker-containment`. It runs all six production-shaped workflow outcomes in
fresh processes and isolated temporary directories: completion, authenticated
rejection, post-provider crash recovery, provider preflight outage, database plus
lost-response replay, and synchronized in-flight duplicates. No real provider or
reusable credential is used by this matrix.

The same job separately crosses all nine guarded local mutations — filesystem
write/delete/mkdir/rename/move, shell execute, and Git stage/commit/push — with
five duplicate/failure adversaries: sequential replay, synchronized concurrent
replay, conflicting key reuse, expired-owner takeover plus stale-owner fencing,
and post-dispatch terminal ambiguity. This produces 45 additional cells without
changing the six production-workflow cases.

Each production case emits a JUnit report and the guarded-mutation matrix emits
one additional report. `scripts/release_evidence_manifest.py` refuses failed,
errored, skipped, missing, or extra cases/cells, hashes every report, and binds
the exact green evidence to the commit, repository, workflow ref, Actions run
and attempt, runner OS, and Python version. The job retains the reports and manifest
for 90 days as `phase1-release-evidence-<run>-<attempt>`. Repository branch
protection must require the named `phase1-release-evidence` check alongside the
existing two jobs; defining a job in YAML cannot change that GitHub setting.

The three required checks are `lint-test-build`, `docker-containment`, and
`phase1-release-evidence`. What the enforcement boundary claims, where it stops,
and which external gates are **not** complete are normative in
**[Phase 1 enforcement contract](phase1-enforcement-contract.md)**.

### Reloading policy

`POST /admin/reload-policy` is **no longer reachable through the router**: the
router is default-deny and that route is classified `trusted_admin`. It was
previously exposed to the sandboxed agent through the catch-all `location /`.
Operators reload policy from the host instead:

```bash
docker compose exec voscus   python -c "import urllib.request; urllib.request.urlopen(urllib.request.Request(
  'http://127.0.0.1:5000/admin/reload-policy', data=b'{}',
  headers={'Content-Type': 'application/json',
           'X-Voscus-Admin-Key': '<operator-credential>'}, method='POST'))"
```

For a larger real agent workload, build from `Dockerfile.agent` or replace that
service's command without adding networks, mounts, capabilities, or secrets.

The provider network gives outbound access only to the typed provider gateway
and Git transport. URL, host, repository, method, operation, and remote-name
allowlists remain enforced in application code. Neither the agent nor the
generic workspace/shell executor has a route to that network, and reusable
provider credentials do not share a filesystem namespace with shell children.

Guarded pushes execute from the immutable source object ID and validated push
URL captured during assessment, not a mutable source ref or remote name. Git
uses a fixed askpass helper that reads the bounded token secret only for a
password prompt; the token is absent from Flask configuration, argv, and the
service environment. Redirects, ambient helpers, repository hooks, unsafe Git
configuration, and interactive prompts remain disabled.

The `./policies` directory must exist before `docker compose up` — it is
bind-mounted read-only into the container, and the mount is configured to
fail immediately (`create_host_path: false`) rather than let Docker
silently create an empty directory that would mask the image's baked-in
policies.

## API

The API listens on `http://localhost:5000` (container port 5000,
published on the host **loopback interface only** — `127.0.0.1`). The
host port can be changed with `VOSCUS_HTTP_PORT`:

```bash
VOSCUS_HTTP_PORT=8080 docker compose up -d
```

Remote network exposure is deliberately not the default: if you need it,
replace the `127.0.0.1:` host binding in `docker-compose.yml` yourself,
preferably behind an authenticated reverse proxy with TLS.

```bash
curl http://localhost:5000/health
```

## Health check

The Compose health check is a **policy-readiness** check, not just a
liveness probe: it requests `GET /health` and requires both
`status == "ok"` and `policy.loaded == true` in the JSON body — the
endpoint returns HTTP 200 even when the policy failed to load, so a
status-code-only check could mark the container healthy while
`/evaluate` returns `503 policy_not_loaded`.

Database readiness is established by successful startup itself, not by
the health check: `create_app()` connects to the database and runs the
idempotent migration runner before the app can serve at all. If that
fails, the gunicorn worker exits and the container never answers the
health check.

The check runs every 10s with a 5s command timeout (the HTTP request
inside it uses a 3s timeout), 5 retries, and a 10s start period.

**`/health` is not general readiness, and `/router-health` is not readiness at
all.** `/router-health` reports only that nginx is running — it stays `200` with
every backend stopped — and `/health` observes only the workspace-executor
backend, not the provider gateway or Git transport. What each endpoint does and
does not prove, and what a client must do when neither can be reached, is
normative in **[Outage behavior](outage-behavior.md)**. The router's
`proxy_next_upstream off` and per-route finite timeouts are specified there too.

## Runtime command

```text
gunicorn -c gunicorn.conf.py --bind 0.0.0.0:5000 --workers 1 --access-logfile - --error-logfile - wsgi:app
```

Exec-form `CMD`, so gunicorn receives `SIGTERM` directly for graceful
shutdown. All server and application logs go to stdout/stderr — nothing
is written to log files inside the container. Voscus's log-redaction
guarantees apply unchanged (no secrets, payloads, review reasons, or raw
exception messages in logs).

### Single-worker enforcement

Policy reloads and in-memory database/policy state are process-local, so more
than one worker would produce split-brain decisions after a reload. Four
cooperating layers keep the deployment single-worker:

1. **`gunicorn.conf.py` (authoritative).** The `CMD` loads it with
   `-c gunicorn.conf.py`. It pins `workers = 1` (which also overrides any
   `WEB_CONCURRENCY` default) and its `on_starting` hook aborts master startup
   if the *effective* worker count is anything other than 1. This runs before
   any worker forks.
2. The image `CMD` also passes an explicit `--workers 1` (self-documenting).
3. `VOSCUS_WORKERS=1` is set in the image and in Compose (declares the
   supported worker count).
4. `create_app()` refuses to start with any declared `VOSCUS_WORKERS`
   value other than exactly `1` (rejects both `< 1` and `> 1`).

An operator who overrides the container command with `--workers 4` no longer
silently bypasses the constraint: the `on_starting` hook sees the effective
count (`4`) and **fails fast at startup** with a clear error, so a multi-worker
deployment cannot run. Horizontal scaling still requires coordinated policy
distribution and a multi-process database architecture (a later phase).

## Configuration

Set via Compose environment interpolation — real values come from an
operator-provided `.env` file (copy `.env.example`) or the shell
environment. `.env` is excluded from git and from the Docker build
context. Never commit real secrets.

| Variable | Container value / default | Meaning |
|---|---|---|
| `VOSCUS_DB_PATH` | `/app/data/voscus.db` (fixed in Compose) | SQLite database inside the persistent volume |
| `VOSCUS_POLICY_PATH` | `/app/policies/default.yaml` (fixed in Compose) | Policy file inside the read-only mount |
| `VOSCUS_WORKERS` | `1` (fixed) | Must be exactly 1 |
| `VOSCUS_HTTP_PORT` | `5000` | Host loopback port for the API |
| `VOSCUS_ENV` | `local` | Environment label |
| `VOSCUS_ADMIN_KEY` | empty | Admin API key; empty = admin endpoints unavailable |
| `VOSCUS_AGENT_KEYS` | empty | `agent_id=api_key,...`; empty = no agent keys |
| `VOSCUS_GITHUB_WEBHOOK_SECRET` | empty | HMAC secret for `POST /webhooks/github`. Empty ⇒ the route returns `503` (verified webhook ingestion unavailable); set it to enable connector-observed decisions from GitHub. |

## Storage and volumes

- **Policies** — `./policies` is bind-mounted read-only at
  `/app/policies`. The container cannot modify the host policy files.
- **SQLite data** — the named volume `voscus_data` is mounted at
  `/app/data`. The **whole directory** is persisted, so SQLite sidecar
  files (`voscus.db-wal`, `voscus.db-shm`) are covered. No database is
  baked into the image.

The container runs as the non-root system user `app`. The image creates
`/app/data` owned by `app:app` before the volume is first mounted — a
**fresh** named volume inherits that ownership, which is what keeps
SQLite writable as non-root. Image ownership initializes fresh named
volumes only; existing volumes retain their previous ownership and may
require a one-time ownership repair (see Upgrading below).

The physical volume name is prefixed with the Compose project name
(typically `voscusphase0_voscus_data`) — never address it as a literal
`voscus_data` in `docker run -v ...` commands; use the Compose-aware
workflows below instead.

A host bind mount (`./data:/app/data`) is possible as an alternative but
is not the default: the host directory is owned by the host user, and the
container's non-root `app` user may not be able to write to it. If you
choose a bind mount, you are responsible for making the directory
writable by the container user.

### Database initialization

The API container initializes the database on startup: `create_app()`
creates the file if missing and applies pending migrations idempotently.
The `audit` and `executions` CLI commands never create or migrate a
database (they open it existing-only and read-only at the SQLite level), and
`approvals` never opens it at all (it calls the API) — **start the stack at
least once before running them against a fresh volume**:

```bash
docker compose up -d
```

## Backup

The backup procedure assumes the service starts out **running**
(`stop` → archive → `start`). If your deployment is intentionally
stopped, omit the final `start`. The archive-producing container must
outlive the copy step, so it is started detached and removed explicitly —
only after its exit code confirms the archive was actually written:

```bash
docker compose stop voscus

container_id="$(docker compose run -d --no-deps --entrypoint python voscus \
  -c 'import tarfile; a = tarfile.open("/tmp/voscus-data.tar.gz", "w:gz"); a.add("/app/data", arcname="."); a.close()')"

cleanup() {
  docker rm -f "$container_id" >/dev/null 2>&1 || true
  docker compose start voscus >/dev/null 2>&1 || true
}
trap cleanup EXIT

exit_code="$(docker wait "$container_id")"
if [ "$exit_code" -ne 0 ]; then
  echo "Backup container failed with exit code $exit_code" >&2
  exit 1
fi

docker cp "$container_id:/tmp/voscus-data.tar.gz" ./voscus-data-backup.tar.gz
```

Never copy a live `voscus.db` file on its own — stop the service first
(as above) so the database and its WAL sidecar files are consistent.

## CLI usage

The same image runs every CLI command, and **all of them are safe while the
API is running** — none of them writes the database directly.

**`evaluate`, `audit`, `executions`** — run them in a one-off container.
`docker compose run` gives it the service's environment and volumes, so it sees
the same policy and database as the API. `evaluate` never touches the database;
`audit log` and `executions get` open genuinely read-only (SQLite `mode=ro`)
connections.

```bash
docker compose run --rm voscus \
  python -m voscus evaluate --action-json /app/examples/action.json

docker compose run --rm voscus \
  python -m voscus audit log --verify
```

**`approvals list | approve | reject`** — these call the authenticated
Approval API, never the database; the running API process is the single writer
and applies every resolution. **The API must be running** (stopping it makes the
command fail with `approval API is unavailable`). Run them inside the API
container, where the API is on `127.0.0.1:5000`, with an operator credential
(`VOSCUS_OPERATOR_KEYS` and `VOSCUS_CURSOR_SIGNING_KEY` must be set for the
service):

```bash
docker compose exec -e VOSCUS_API_URL=http://127.0.0.1:5000 \
  -e VOSCUS_OPERATOR_KEY=<your-operator-key> voscus \
  python -m voscus approvals list

docker compose exec -e VOSCUS_API_URL=http://127.0.0.1:5000 \
  -e VOSCUS_OPERATOR_KEY=<your-operator-key> voscus \
  python -m voscus approvals approve <id> --reason "Checked code, looks good"
```

Or run the CLI on the host (`pip install voscus-cli`) against the published
port: `VOSCUS_API_URL=http://127.0.0.1:5000 voscus approvals list`.

> **Git Bash on Windows** rewrites arguments that start with `/` (such as
> `/app/examples/action.json`) into Windows paths before Docker sees them. Use
> PowerShell, or prefix the command with `MSYS_NO_PATHCONV=1`.

## Upgrading from the previous Compose configuration

Earlier versions of this repository defined the service as `web`, mounted
the data volume at `/data`, and loaded `.env.example` at runtime. After
pulling this version, run the one-time upgrade below. **Never add `-v` or
`--volumes` to `docker compose down` during an upgrade — that would
delete the persistent SQLite volume and your database with it.**

```bash
# Stop the old deployment and remove the obsolete `web` container.
docker compose down --remove-orphans

# Build the renamed service BEFORE using it for maintenance — a failed
# build stops the upgrade before the persistent volume is touched.
docker compose build voscus

# Repair ownership only when upgrading an existing volume that needs it.
# (Image ownership initializes fresh named volumes; existing volumes
# retain their previous ownership and may be unwritable by the app user.)
docker compose run --rm --no-deps --user root voscus chown -R app:app /app/data

# Start the repaired deployment.
docker compose up -d
```

## Intentional adaptations from the original checklist

This deployment deliberately differs from the task's literal sketches in
four repo-aware ways:

1. **`python:3.12-slim`** instead of `python:3.11-slim` — the repository
   already pinned 3.12 and CI tests on Python 3.12; shipping an older
   runtime than the tested interpreter is a regression risk with no
   benefit.
2. **Named data volume** (`voscus_data:/app/data`) instead of a
   `./data:/app/data` bind mount — avoids host UID/GID write failures for
   the non-root container user; database access goes through the
   Compose-aware backup workflow above.
3. **Policy *directory* mount** (`./policies`, the task's own stated
   preference) instead of a single `./policies.yaml` file.
4. **`wsgi:app` gunicorn target** (the repository's established WSGI
   entrypoint) instead of a `voscus.app:create_app()` factory string.

## Resumable production agent workflow

`scripts/production_agent_workflow.py` is the release workload. It runs inside
the credential-blind agent image and uses only `VoscusClient` to create a
session/run, write and read back a file, execute a verification script, stage
exact bytes, commit, push one branch, and create a pull request. Every mutation
uses a stable key derived from `VOSCUS_WORKFLOW_KEY_PREFIX`, so rerunning the
container after an approval or restart replays completed work.

Shell-script execution and staging pause with exit code 75 and a JSON checkpoint.
A named operator resolves the reported approval from a separate trusted process
with `scripts/production_operator.py`; the operator credential must never be
mounted into `voscus-agent-sandbox`. Resume with the returned approval ID in
`VOSCUS_SHELL_APPROVAL_ID` or `VOSCUS_STAGE_APPROVAL_ID`.

If the supplied approval was rejected, expired, or cancelled, the guarded
operation returns only that narrow terminal outcome. The runner dispatches no
downstream operation, marks the run `cancelled`, ends the session, emits a
`stage=stopped` checkpoint, and exits with code 3. It does not need—and cannot
use—the operator-only approval-detail API. Rerunning an already successful
workflow emits `stage=completed_replay` and exits without resubmitting any
mutation.

The push/PR proof is deliberately opt-in. It requires an explicitly disposable
repository, a checked-out feature branch in the shared workspace, an `origin`
HTTPS URL allowed by the Git transport, a scoped Git HTTPS token, and a GitHub
gateway token/allowlist. Required agent variables are
`VOSCUS_WORKFLOW_GITHUB_OWNER`, `VOSCUS_WORKFLOW_GITHUB_REPOSITORY`, and
`VOSCUS_WORKFLOW_BRANCH`; the base defaults to `main`. Do not claim the release
workflow passed unless the final `stage=completed` checkpoint and server-side
audit/linkage verification were recorded against that disposable repository.

The credentialed runner is additionally pinned to repository
`voscus-production-agent-workflow-demo`, branch
`codex/production-agent-workflow`, base `main`, and path `workflow_change.py`.
It refuses to start unless `VOSCUS_WORKFLOW_DISPOSABLE_CONFIRMATION` is exactly
`RUN DISPOSABLE GITHUB WORKFLOW`. This is a structural blast-radius backstop;
the server-side repository/remote allowlists and scoped credentials remain
mandatory. PR creation carries the exact OID returned by guarded push. The
gateway observes that branch OID immediately before dispatch, binds it into the
capability and recovery evidence, and treats a mismatching GitHub PR response as
an ambiguous outcome that must not be redispatched.

`tests/test_production_workflow_live.py` is the credential-free production-shaped
rehearsal. It uses real HTTP SDK clients, authenticated operator API approval and
rejection, real guarded file/shell/Git executors, a temporary bare remote, two
stop/resume boundaries, and a stateful provider stand-in. It proves successful
orchestration/linkage, rejection with no downstream side effect, post-PR terminal-
report crash recovery through fresh server-owned evidence without redispatch, and
a pre-dispatch GitHub 503 retry with a fenced replacement owner. Two concurrent
terminal duplicate callers return `completed_replay`; all failure/replay cases
retain exactly one provider PR POST. The rehearsal also injects a temporary SQLite
failure before lifecycle persistence, loses a successful run-creation response
after commit, and synchronizes two callers after both observe the same RUNNING run.
Stable keys yield one session, one run, one commit, and one PR in those cases. The
same runner has also recorded a completed checkpoint against the explicitly
disposable public GitHub repository with scoped Git and GitHub credentials. A
green mandatory release-runner record remains the principal environment evidence
gate. Allowlisted workflow dispatches must implement the documented
`voscus_correlation_id`/`run-name` contract; lost run-ID responses remain UNKNOWN
until the read-only verifier finds exactly one correlated run, without redispatch.

The separate `voscus-reconciler` process schedules those evidence checks
automatically. It selects only execution-linked GitHub UNKNOWN rows whose tenant,
project, action, and execution links agree; checks a bounded batch every loop;
and applies a five-minute retry interval after an inconclusive read or provider
error. A conclusive GET observation atomically finalizes both execution and
gateway ledger. Inconclusive state remains UNKNOWN and is audited as an attempt.
The containment overlay gives this process only `provider_egress` plus the scoped
GitHub secret—no broker network, workspace, inbound port, operator credential, or
mutation gateway. Persistent provider-read failures prevent the successful-sweep
heartbeat from being refreshed.

## Limitations

- **One gunicorn worker only.** Policy reloads and in-memory state are
  process-local.
- **No role replicas.** The base topology has one application process. The
  containment topology has exactly one `workspace_executor`, one
  `provider_gateway`, one `git_transport_executor`, and one reconciler sharing
  the WAL-enabled database; the dependent roles wait for the workspace service
  to finish migrations. Never replicate an application role or run a second
  instance of the same role.
- **No horizontal scaling with SQLite.**
- This Compose configuration is **not a high-availability deployment**.
- The bind-mounted `./policies` directory must exist before
  `docker compose up`.
- If you switch to a host bind mount for data, the host directory
  permissions must permit writes by the container's non-root user.
- The base Compose file alone is not an untrusted-agent containment boundary;
  production enforcement requires `docker-compose.containment.yml`.
- Docker daemon administrators and host root remain trusted. Container escape
  and a compromised Docker daemon are outside the Phase 1 threat model.
- A Docker CLI/daemon is required. The dedicated CI job fails before pytest if
  either is unavailable; the gate is complete only after that job records a green
  container execution, not from static tests alone.
- The Git transport and workspace executor share the working-tree volume, but
  Git metadata is a separate volume writable only by the Git transport. A
  production repository must therefore be initialized or restored into
  `voscus_git_metadata`, not an underlying `/workspace/.git` directory.
