# cryptopener — development bundles. Everything runs via uv; `just` lists all.

set shell := ["bash", "-euo", "pipefail", "-c"]

# Files scanned for secrets. detect-secrets-hook only accepts explicit file
# names (directories are silently ignored), and without a git repo
# `detect-secrets scan` cannot enumerate files — so build the list with find.
SCAN_FILES := `(find src tests config -type f -not -path '*/__pycache__/*'; echo pyproject.toml README.md justfile) | tr '\n' ' '`

default:
    @just --list --unsorted

# Sync all dependencies (runtime + dev tools) into .venv
install:
    uv sync

# Refresh the lockfile and re-sync
upgrade:
    uv lock --upgrade
    uv sync

# Build wheel + sdist into dist/
build:
    uv build

# Lint with ruff
lint:
    uv run ruff check .

# Fix lint findings and format the code
fix:
    uv run ruff check --fix .
    uv run ruff format .

# Format the code with ruff
format:
    uv run ruff format .

# Verify formatting without changing files
format-check:
    uv run ruff format --check .

# Static type checking with ty
type:
    uv run ty check

# Security lint with bandit
security:
    uv run bandit -c pyproject.toml -r .

# Audit dependencies for known CVEs with pip-audit
audit:
    uv run pip-audit --skip-editable

# Fail on any new secret vs .secrets.baseline
# (named secret-scan, not a bare 'secrets' recipe name: detect-secrets' config
# transformer false-positives on a bare keyword-with-colon line)
secret-scan:
    uv run detect-secrets-hook --baseline .secrets.baseline {{ SCAN_FILES }}

# Regenerate .secrets.baseline from the current tree
secret-scan-baseline:
    uv run detect-secrets scan {{ SCAN_FILES }} > .secrets.baseline

# Run the test suite
test:
    uv run pytest -q

# Run tests with a coverage report; fails below the threshold.
# Every external effect (mounts, cryptsetup, prompts) is faked, so the
# suite is safe to run anywhere.
COV_THRESHOLD := "95"
coverage:
    uv run pytest --cov=cryptopener --cov-report=term-missing --cov-fail-under={{ COV_THRESHOLD }}

# Full quality + security gate (what CI should run)
check: lint format-check type security audit secret-scan coverage

# Validate the manifest (JSON schema + internal rules)
validate CONFIG="config/mounts.yml":
    uv run cryptopener --validate --config {{ CONFIG }}

# List auth methods and entries in mount order
list CONFIG="config/mounts.yml":
    uv run cryptopener --list --config {{ CONFIG }}

# Show the mount plan without changing anything
dry-run CONFIG="config/mounts.yml":
    uv run cryptopener --dry-run --config {{ CONFIG }}

# Run the CLI with arbitrary args, e.g.: just run --version or just run --dry-run
run *ARGS:
    uv run cryptopener {{ ARGS }}

# Remove caches and build artifacts
clean:
    find . -type d \( -name __pycache__ -o -name .pytest_cache -o -name .ruff_cache \) -prune -exec rm -rf {} +
    rm -rf dist

# clean + remove .venv
distclean: clean
    rm -rf .venv