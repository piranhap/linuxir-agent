"""Shared test configuration: tier markers by directory and fixture paths.

Every test lives in exactly one tier directory (``unit``, ``integration``, ``e2e``,
``smoke``) and is marked with that tier automatically, so ``pytest -m <tier>`` selects it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
FIXTURES_DIR = TESTS_DIR / "fixtures"
EVIDENCE_DIR = FIXTURES_DIR / "evidence"
REPO_ROOT = TESTS_DIR.parent

TIERS = {
    "unit": "fast, isolated tests of a single module (tests/unit)",
    "integration": "tests across modules or adapters over fixtures (tests/integration)",
    "e2e": "end-to-end pipeline runs through the CLI (tests/e2e)",
    "smoke": "fast 'does it start' checks (tests/smoke)",
}


def pytest_configure(config: pytest.Config) -> None:
    # Also registered in pyproject.toml; registering twice is harmless and keeps
    # --strict-markers working when pytest runs without that config.
    for name, desc in TIERS.items():
        config.addinivalue_line("markers", f"{name}: {desc}")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    for item in items:
        tier = item.path.parent.name
        if tier in TIERS:
            item.add_marker(getattr(pytest.mark, tier))


@pytest.fixture(scope="session")
def evidence_dir() -> Path:
    """The synthetic post-attack Linux tree. Read-only: never write under it."""
    return EVIDENCE_DIR


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT
