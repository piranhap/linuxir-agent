# Recipe names are a contract: docs (README, AGENTS.md) and CI call them by name.

[group('setup')]
setup:
    uv sync --all-extras --all-groups
    uv run pre-commit install

[group('build')]
build:
    rm -rf dist
    uv build

[group('test')]
test *args:
    uv run pytest {{ args }}

[group('test')]
test-unit *args:
    uv run pytest -m unit {{ args }}

[group('test')]
test-integration *args:
    uv run pytest -m integration {{ args }}

[group('test')]
test-e2e *args:
    uv run pytest -m e2e {{ args }}

[group('test')]
test-smoke *args:
    uv run pytest -m smoke {{ args }}

[group('test')]
cov:
    uv run pytest --cov --cov-report=term-missing --cov-report=html --cov-report=xml

[group('lint')]
lint:
    uv run ruff check src tests

[group('lint')]
typecheck:
    uv run ty check src

[group('fmt')]
fmt:
    uv run ruff format src tests
    uv run ruff check --fix src tests

[group('fmt')]
fmt-check:
    uv run ruff format --check src tests

[group('security')]
audit:
    #!/usr/bin/env bash
    set -euo pipefail
    req="$(mktemp)"; trap 'rm -f "$req"' EXIT
    uv export --frozen --all-extras --no-dev --no-emit-project --format requirements-txt -o "$req" >/dev/null
    uv run pip-audit --strict --disable-pip --require-hashes -r "$req"

[group('security')]
secrets:
    #!/usr/bin/env bash
    set -euo pipefail
    if ! command -v gitleaks >/dev/null 2>&1; then
        echo "gitleaks not found. Install: https://github.com/gitleaks/gitleaks#installing" >&2
        echo "  e.g. 'brew install gitleaks' or download a release binary into ~/.local/bin" >&2
        exit 127
    fi
    gitleaks git --redact --no-banner .

[group('security')]
sbom:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p dist
    req="$(mktemp)"; trap 'rm -f "$req"' EXIT
    uv export --frozen --all-extras --no-dev --no-emit-project --no-hashes --format requirements-txt -o "$req" >/dev/null
    uv run cyclonedx-py requirements "$req" --of JSON -o dist/linuxir-sbom.cdx.json
    echo "SBOM written to dist/linuxir-sbom.cdx.json"

[group('docs')]
validate:
    docz validate

[group('run')]
serve:
    uv run linuxir serve

[group('run')]
demo:
    uv run linuxir analyze --case cases/sample-case.yaml --offline
