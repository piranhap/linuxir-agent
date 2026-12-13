set shell := ["bash", "-eu", "-o", "pipefail", "-c"]

import 'linuxir.just'

_default:
    @just --list --unsorted

[group('gate')]
ci: lint test
    @echo "✓ CI pipeline complete"

[group('gate')]
check: lint test
    @echo "✓ Pre-commit checks passed"
