# Contributing to Voscus

Thanks for helping. Voscus is a security product, so the bar is a bit higher
than usual: every behavior that affects what an agent may do has to be both
**documented** and **enforced by a test**.

## Development setup

Requires Python 3.12 or newer.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # macOS/Linux: source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements-dev.txt
pip install -e .                      # makes `voscus` importable outside pytest
```

Run the API locally from the repository root:

```powershell
flask --app wsgi run --port 5000 --without-threads
```

Open `http://127.0.0.1:5000/health`.

> **Keep `--without-threads`.** The app holds one SQLite connection per process
> (the same single-worker model gunicorn enforces in Docker). Flask's development
> server is threaded by default and serves requests on other threads, which
> SQLite rejects; every database-backed route (decisions, approvals, executions)
> would then return `500 internal_error`.

On Windows, `.\scripts\test.cmd` creates or reuses `.venv`, installs the
development requirements, and runs the test suite in one step.

## Quality gates

Every change must pass these locally before review:

```powershell
pytest --cov=src/            # tests + coverage (floor: 80%)
pylint src/                  # lint gate: must score 10.00/10
pytest -m integration -q     # cross-system integration suite
pytest -m performance -q     # performance budgets (excluded by default)
.\scripts\quality.cmd        # all of the above in one step
```

Tests marked `docker` need a running Docker daemon and are skipped without one.
See [docs/testing.md](docs/testing.md) for markers, the golden decision cases,
and how to change a golden expectation on purpose.

## Conventions

- **Fail closed.** When Voscus cannot be sure an action is allowed, it refuses.
- **Documented and tested.** A guarantee that exists only in code gets
  documented; one that exists only in the docs gets a test.
- **Contracts are files.** The agent-reachable surface is declared in
  [`config/phase1_action_surface.yaml`](config/phase1_action_surface.yaml) and
  checked by tests; changing what an agent can reach means changing that file
  and [docs/phase1-enforcement-contract.md](docs/phase1-enforcement-contract.md)
  in the same change.
- **No new dependencies** without a stated reason.

## Continuous integration

GitHub Actions runs on every push and pull request. Three jobs must all pass:

| Job | What it proves |
|---|---|
| `lint-test-build` | Lint, the non-Docker test suite, the production image build, and its container smoke test |
| `docker-containment` | The split-role Compose topology, plus the authenticated SDK and negative-authority boundary proof |
| `phase1-release-evidence` | The production-workflow, adversarial and crash-window test matrices, then verifies the Docker evidence and binds it into the release-evidence manifest |

## Branch protection

Protect the default branch (`master`) in GitHub under
`Settings > Branches > Branch protection rules`:

1. Require a pull request before merging.
2. Require status checks to pass, and select **all three** jobs above:
   `lint-test-build`, `docker-containment` and `phase1-release-evidence`.
   Requiring only the first would let a change that breaks the containment
   boundary or the release evidence merge cleanly.
3. Do not allow bypassing these settings.

Branch protection is a repository setting rather than a file, so nothing in this
repository can prove it is configured. The enforcement contract records it as an
external gate, not as complete.

## Releasing

The package is published to PyPI as `voscus-cli` by
[`.github/workflows/publish.yml`](.github/workflows/publish.yml), using PyPI
Trusted Publishing: no PyPI token exists anywhere, and every file is uploaded
with an attestation proving which commit and workflow built it.

1. Bump `__version__` in `src/voscus_sdk/version.py` and merge to `master`.
2. Create a GitHub release whose tag equals that version (for example `0.3.0`).
   Publishing the release builds and uploads the package. The workflow refuses
   a tag that does not match the package version.
3. To publish a release that already exists, run **Publish to PyPI** from the
   Actions tab with the tag as input.

Do not upload with `twine` from a workstation; files without an attestation
cannot be traced back to this repository.
