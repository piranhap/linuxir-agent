[group('build')]
build:
    uv sync --extra dev --extra web

[group('test')]
test:
    uv run pytest -q

[group('lint')]
lint:
    uvx ruff check src tests

[group('fmt')]
fmt:
    uvx ruff format src tests

[group('docs')]
validate:
    docz validate

[group('run')]
serve:
    uv run linuxir serve

[group('run')]
demo:
    uv run linuxir analyze --case cases/sample-case.yaml --offline
