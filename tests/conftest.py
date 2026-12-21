from pathlib import Path

import pytest

from hookpraman.lab import Lab


@pytest.fixture
def lab(tmp_path: Path) -> Lab:
    """Isolate test trust anchors and persistent state."""
    return Lab.fresh(tmp_path / "register.db")
