import base64
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3

import pytest

from rahegate.cli import main, run_demo
from rahegate.dashboard import export_dashboard, snapshot as read_snapshot
from rahegate.detections import detect
from rahegate.store import Store


def embedded(html):
    return json.loads(re.search(r'<script type="application/json" id="snapshot">(.*?)</script>', html, re.S).group(1))


def test_demo_dashboard_matches_database(tmp_path):
    result = run_demo(tmp_path / "demo")
    html = Path(result["dashboard"]).read_text()
    data = embedded(html)
    assert data["mode"] == "synthetic_demo"
    assert data["metrics"] == result["metrics"]
    assert data["audit_valid"] is True
    assert data["benchmark"]["scenario_count"] == 20
    assert data["benchmark"]["passed"] == 20
    assert data["cloudtrail"]["alert_count"] == 4
    assert data["cloudtrail"]["evaluation"]["matched"]
    assert len(data["benchmark"]["cases"]) == 20
    assert len(data["findings"]) == 6
    resolved, = [f for f in data["findings"] if f["status"] == "RESOLVED"]
    assert resolved["approval"]["used"] == 1
    assert resolved["plan"]["will_execute"] is False
    assert any(a["event"] == "remediation.success" for a in data["audit"])


def test_export_does_not_write_to_database(tmp_path):
    db = tmp_path / "read-only.db"
    with Store(db):
        pass
    before = db.read_bytes()
    assert main(["dashboard", "--db", str(db), "--output", str(tmp_path / "dashboard.html")]) == 0
    assert db.read_bytes() == before
    data = embedded((tmp_path / "dashboard.html").read_text())
    assert data["mode"] == "local_snapshot"
    assert "benchmark" not in data


def test_untrusted_content_cannot_escape_data_element(tmp_path, store, snapshot):
    malicious = '</script><img src=x onerror=alert(1)> {{JS}}'
    store.upsert(replace(detect(snapshot)[0], title=malicious))
    html = export_dashboard(store.path, tmp_path / "dashboard.html").read_text()
    assert malicious not in html
    assert embedded(html)["findings"][0]["title"] == malicious
    assert html.count("</script>") == 2
    assert "{{JS}}" in html  # data is not substituted as a template marker


def test_inline_script_csp_hash_matches(tmp_path):
    db = tmp_path / "empty.db"
    with Store(db):
        pass
    html = export_dashboard(db, tmp_path / "dashboard.html").read_text()
    script = re.search(r'<script>(.*?)</script>', html, re.S).group(1)
    digest = base64.b64encode(sha256(script.encode()).digest()).decode()
    assert f"script-src 'sha256-{digest}'" in html
    assert "connect-src 'none'" in html


def test_missing_database_is_not_created(tmp_path):
    db = tmp_path / "missing.db"
    with pytest.raises(FileNotFoundError):
        export_dashboard(db, tmp_path / "dashboard.html")
    assert not db.exists()


def test_dashboard_refuses_database_as_output(tmp_path):
    db = tmp_path / "data.db"
    with Store(db):
        pass
    before = db.read_bytes()
    with pytest.raises(ValueError):
        export_dashboard(db, db)
    assert db.read_bytes() == before


def test_corrupted_audit_reported(tmp_path):
    result = run_demo(tmp_path / "demo")
    with sqlite3.connect(result["database"]) as conn:
        conn.execute("UPDATE audit SET hash='tampered' WHERE sequence=1")
    assert read_snapshot(result["database"])["audit_valid"] is False


def test_optional_cloudtrail_log(tmp_path):
    from rahegate.evaluation.cloudtrail import DEMO_LOG
    db = tmp_path / "empty.db"
    with Store(db):
        pass
    out = tmp_path / "dashboard.html"
    assert main(["dashboard","--db",str(db),"--output",str(out),"--cloudtrail-file",str(DEMO_LOG)]) == 0
    data = embedded(out.read_text())
    assert data["cloudtrail"]["alert_count"] == 4
    assert "evaluation" not in data["cloudtrail"]
    assert data["mode"] == "local_snapshot"
