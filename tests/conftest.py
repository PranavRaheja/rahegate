from pathlib import Path
import json
import pytest
from rahegate.store import Store

ROOT = Path(__file__).resolve().parents[1]

@pytest.fixture
def snapshot():
    return json.loads((ROOT / "fixtures" / "demo_resources.json").read_text())

@pytest.fixture
def store(tmp_path):
    db = Store(tmp_path / "test.db")
    try:
        yield db
    finally:
        db.close()
