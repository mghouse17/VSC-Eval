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
The `approvals` and `audit` CLI commands never create or migrate a
database (they open it existing-only, and `audit` additionally opens it
read-only at the SQLite level) — **start the stack at least once before
running them against a fresh volume**:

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

The same image runs every CLI command. `docker compose run` creates a
one-off container with the service's environment and volumes, so the CLI
sees the same policy and database as the API.

**Safe while the API is running** (no database access, or read-only at
the SQLite level):

```bash
docker compose run --rm voscus \
  python -m voscus evaluate --action-json /app/examples/action.json

docker compose run --rm voscus \
  python -m voscus approvals list

docker compose run --rm voscus \
  python -m voscus audit log

docker compose run --rm voscus \
  python -m voscus audit log --verify
```

`evaluate` never touches the database; `approvals list` and `audit log`
open genuinely read-only (SQLite `mode=ro`) connections.

**Write-capable commands** — `approvals approve` and `approvals reject`
modify the shared database. Voscus requires a single writer, and the
running API process is that writer. Stop it first:

```bash
docker compose stop voscus

docker compose run --rm voscus \
  python -m voscus approvals approve <id> --reason "Checked code, looks good"

docker compose start voscus
```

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

## Limitations

- **One gunicorn worker only.** Policy reloads and in-memory state are
  process-local.
- **One Voscus application container per SQLite database.** Never mount
  the same volume into multiple replicas.
- **No horizontal scaling with SQLite.**
- This Compose configuration is **not a high-availability deployment**.
- The bind-mounted `./policies` directory must exist before
  `docker compose up`.
- If you switch to a host bind mount for data, the host directory
  permissions must permit writes by the container's non-root user.
