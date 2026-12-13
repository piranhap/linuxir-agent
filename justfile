set shell := ["bash", "-eu", "-o", "pipefail", "-c"]

import 'linuxir.just'

_default:
    @just --list --unsorted

[group('gate')]
check: fmt-check lint typecheck test
    @echo "✓ Checks passed (fmt-check, lint, typecheck, test)"

[group('gate')]
ci: check
    @echo "✓ CI pipeline complete"

[group('gate')]
release-check: check audit secrets build sbom
    uv run --with twine twine check dist/*.whl dist/*.tar.gz
    if command -v docz >/dev/null 2>&1; then docz validate --strict; else echo "docz not on PATH; skipping docz validate --strict"; fi
    @echo "✓ Release checks passed"
