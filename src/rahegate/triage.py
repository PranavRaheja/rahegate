"""Deterministic runbook retrieval and assessment; no LLM or API keys required."""
from __future__ import annotations

from pathlib import Path
import re

RUNBOOKS = Path(__file__).resolve().parent / "data" / "runbooks"


def retrieve_runbook(control_id: str, directory: Path | None = None) -> dict:
    base = directory or RUNBOOKS
    # Never use untrusted identifiers as unvalidated filenames.
    name = control_id if re.fullmatch(r"[A-Za-z0-9_]{1,100}", control_id) else "GENERIC_EXTERNAL"
    target = base / f"{name}.md"
    if not target.is_file():
        target = base / "GENERIC_EXTERNAL.md"
    return {"path": target.name, "text": target.read_text(encoding="utf-8")[:6000]}


def triage(finding: dict, runbook_dir: Path | None = None) -> dict:
    runbook = retrieve_runbook(finding["control_id"], runbook_dir)
    severity = finding["severity"]
    if severity in ("CRITICAL", "HIGH"):
        priority = "P1"
    elif severity == "MEDIUM":
        priority = "P2"
    else:
        priority = "P3"
    automated = finding["control_id"] == "S3_PAB_INCOMPLETE" and finding["origin"] in ("aws", "fixture")
    return {"finding_id": finding["id"], "priority": priority, "recommended_owner": "Cloud Security / Resource Owner",
            "automation_eligible": automated, "runbook": runbook["path"],
            "investigation_steps": runbook["text"][:2400],
            "disclaimer": "Priority is a triage heuristic, not proof of exploitation. A human approves all live changes."}
