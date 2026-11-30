import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


@pytest.fixture()
def store(tmp_path, monkeypatch):
    """Base SQLite isolée + traçage réinitialisé pour chaque test."""
    from agentlens import sdk
    from agentlens.config import settings
    from agentlens.store import Store
    monkeypatch.setattr(settings, "db_path", tmp_path / "test.db")
    st = Store(tmp_path / "test.db")
    sdk.init("tests", store=st)
    return st


@pytest.fixture()
def mock_client():
    from agentlens.llm import get_client
    return get_client("mock")
