"""The Lambda zip is built from fileset("rahegate/**/*.{py,md,json}") in lambda.tf; import it in isolation."""
import shutil
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
HANDLERS = ["scanner", "ingest", "preflight", "request_approval", "approval_api", "execute", "verify",
            "record_outcome"]


def test_every_handler_imports_from_the_packaged_files(tmp_path):
    for pattern in ("*.py", "*.md", "*.json"):
        for path in (SRC / "rahegate").rglob(pattern):
            if "__pycache__" in path.parts:
                continue
            target = tmp_path / path.relative_to(SRC)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
    code = (f"import sys; sys.path.insert(0, {str(tmp_path)!r}); import importlib; "
            + "; ".join(f"getattr(importlib.import_module('rahegate.handlers.{h}'), 'handler')" for h in HANDLERS)
            + "; from rahegate.triage import retrieve_runbook; assert 'S3_PAB' in retrieve_runbook('S3_PAB_INCOMPLETE')['text']")
    result = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, cwd=tmp_path)
    assert result.returncode == 0, result.stderr
