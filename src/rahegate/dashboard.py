"""Read-only, self-contained analyst dashboard exported from a local SQLite snapshot."""
from __future__ import annotations

from contextlib import closing
import base64
import hashlib
import json
import sqlite3
from pathlib import Path

from .models import utcnow
from .store import Store
from .triage import triage
from .remediation import plan

ASSETS = Path(__file__).parent / "data" / "dashboard"


def snapshot(db: str | Path, demo: bool = False) -> dict:
    """Read a consistent snapshot; never initialize, migrate or modify the source DB."""
    path = Path(db).resolve(strict=True)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")
        conn.execute("BEGIN")
        # Reuse existing read methods without invoking Store's schema initializer.
        store = Store.__new__(Store)
        store.path, store.db = str(path), conn
        findings = store.list_findings()
        for finding in findings:
            fid = finding["id"]
            approval = store.approval(fid)
            finding["triage"] = triage(finding)
            finding["plan"] = plan(finding, approval)
            finding["approval"] = approval
            reviewed = conn.execute("SELECT * FROM reviews WHERE finding_id=?", (fid,)).fetchone()
            finding["review"] = dict(reviewed) if reviewed else None
        audit = []
        for row in conn.execute("SELECT * FROM audit ORDER BY sequence DESC"):
            item = dict(row)
            item["payload"] = json.loads(item.pop("payload_json"))
            audit.append(item)
        data = {"generated_at": utcnow(), "mode": "synthetic_demo" if demo else "local_snapshot",
                "metrics": store.metrics(), "findings": findings, "audit": audit,
                "audit_valid": store.verify_audit_chain()}
        conn.rollback()
    return data


def export_dashboard(db: str | Path, output: str | Path, *, demo: bool = False, benchmark: dict | None = None, cloudtrail: dict | None = None) -> Path:
    data = snapshot(db, demo)
    if benchmark is not None:
        data["benchmark"] = benchmark
    if cloudtrail is not None:
        data["cloudtrail"] = cloudtrail
    # Avoid script-element termination and Unicode line separator issues from untrusted data.
    encoded = json.dumps(data, ensure_ascii=True, separators=(",", ":")).replace("<", "\\u003c")
    script = "\n".join((ASSETS / name).read_text(encoding="utf-8") for name in (
        "state.js", "components.js", "overview.js", "findings.js", "remediation.js",
        "audit.js", "detail.js", "evaluation.js", "cloudtrail.js", "theme.js", "shell.js",
    ))
    css = (ASSETS / "style.css").read_text(encoding="utf-8")
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    template = (ASSETS / "index.html").read_text(encoding="utf-8")
    for marker, value in (("{{CSP_HASH}}", digest), ("{{CSS}}", css), ("{{JS}}", script)):
        template = template.replace(marker, value)
    # Insert untrusted JSON last; never reinterpret any template marker inside data.
    template = template.replace("{{DATA}}", encoded, 1)
    out = Path(output)
    if out.resolve() == Path(db).resolve():
        raise ValueError("Dashboard output must not overwrite its source database")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(template, encoding="utf-8")
    return out
