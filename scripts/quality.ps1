param(
    [switch]$SkipPerformance
)

# Local quality gate: lint (10.00/10) -> tests with coverage (>= 80%) ->
# performance budgets. Mirrors scripts/test.ps1 bootstrap. Stops on first
# failure so CI parity is obvious locally.

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $VenvPython)) {
    python -m venv (Join-Path $RepoRoot ".venv")
}

& $VenvPython -m pip install --upgrade pip
& $VenvPython -m pip install -r (Join-Path $RepoRoot "requirements-dev.txt")

Write-Host "== pylint src/ ==" -ForegroundColor Cyan
& $VenvPython -m pylint src/
if ($LASTEXITCODE -ne 0) { throw "pylint failed" }

Write-Host "== pytest (coverage gate) ==" -ForegroundColor Cyan
& $VenvPython -m pytest tests/ --cov=src --cov-report=term-missing --cov-fail-under=80
if ($LASTEXITCODE -ne 0) { throw "tests/coverage failed" }

if (-not $SkipPerformance) {
    Write-Host "== pytest -m performance ==" -ForegroundColor Cyan
    & $VenvPython -m pytest -m performance -q
    if ($LASTEXITCODE -ne 0) { throw "performance budgets failed" }
}

Write-Host "All quality gates passed." -ForegroundColor Green
