"""pytest setup: make `harness` importable and skip cleanly without a build."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from harness import KESTREL  # noqa: E402


def pytest_sessionstart(session):
    if not KESTREL.exists():
        pytest.exit(f"{KESTREL} not found: run `cargo build --release -p kestrel-mqtt` first", 2)
