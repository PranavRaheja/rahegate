"""Local operational store: persistent findings, approvals and a hash-linked audit trail.

SQLite audit chains are *tamper-evident for accidental changes*, not tamper-proof.
For production use centralized immutable logs and identity-backed approvals.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from statistics import mean
from datetime import datetime
from .models import Finding, digest, utcnow


class Store:
    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA busy_timeout=5000")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY, control_id TEXT NOT NULL, account_id TEXT NOT NULL,
                region TEXT NOT NULL, resource_id TEXT NOT NULL, resource_type TEXT NOT NULL,
                title TEXT NOT NULL, description TEXT NOT NULL, severity TEXT NOT NULL,
                evidence_json TEXT NOT NULL, evidence_digest TEXT NOT NULL,
                origin TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'OPEN',
                first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                observations INTEGER NOT NULL DEFAULT 1, resolved_at TEXT
            );
            CREATE TABLE IF NOT EXISTS approvals (
                finding_id TEXT PRIMARY KEY REFERENCES findings(id),
                actor TEXT NOT NULL, reason TEXT NOT NULL, approved_at TEXT NOT NULL,
                evidence_digest TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS audit (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL, event TEXT NOT NULL, payload_json TEXT NOT NULL,
                previous_hash TEXT NOT NULL, hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS processed_events (
                event_id TEXT PRIMARY KEY, received_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS reviews (
                finding_id TEXT PRIMARY KEY REFERENCES findings(id),
                verdict TEXT NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL,
                reviewed_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS triage_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id TEXT NOT NULL REFERENCES findings(id),
                method TEXT NOT NULL, latency_ms REAL NOT NULL,
                recorded_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
        """)
        self.db.commit()

    def close(self) -> None:
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def _audit(self, event: str, payload: dict) -> None:
        previous = self.db.execute("SELECT hash FROM audit ORDER BY sequence DESC LIMIT 1").fetchone()
        previous_hash = previous["hash"] if previous else "GENESIS"
        created_at = utcnow()
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        event_hash = digest({"at": created_at, "event": event, "payload": payload_json, "previous": previous_hash})
        self.db.execute("INSERT INTO audit(created_at,event,payload_json,previous_hash,hash) VALUES (?,?,?,?,?)",
                        (created_at, event, payload_json, previous_hash, event_hash))

    def upsert(self, finding: Finding) -> str:
        # Preserve a surrounding ingestion transaction/savepoint, if present.
        already_in_transaction = self.db.in_transaction
        if not already_in_transaction:
            self.db.execute("BEGIN")
        try:
            action = self._upsert_uncommitted(finding)
            if not already_in_transaction:
                self.db.commit()
            return action
        except Exception:
            if not already_in_transaction:
                self.db.rollback()
            raise

    def _upsert_uncommitted(self, finding: Finding) -> str:
        evidence_json = json.dumps(finding.evidence, sort_keys=True, default=str)
        evidence_digest = digest(finding.evidence)
        row = self.db.execute("SELECT status,evidence_digest FROM findings WHERE id=?", (finding.id,)).fetchone()
        if row is None:
            self.db.execute("""INSERT INTO findings
                (id,control_id,account_id,region,resource_id,resource_type,title,description,severity,
                 evidence_json,evidence_digest,origin,status,first_seen,last_seen)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (finding.id, finding.control_id, finding.account_id, finding.region, finding.resource_id,
                 finding.resource_type, finding.title, finding.description, finding.severity,
                 evidence_json, evidence_digest, finding.origin, "OPEN", finding.observed_at, finding.observed_at))
            action = "created"
        else:
            self.db.execute("""UPDATE findings SET title=?, description=?, severity=?, evidence_json=?,
                evidence_digest=?, origin=?, last_seen=?, observations=observations+1,
                status='OPEN', resolved_at=NULL WHERE id=?""",
                (finding.title, finding.description, finding.severity, evidence_json, evidence_digest,
                 finding.origin, finding.observed_at, finding.id))
            if row["evidence_digest"] != evidence_digest or row["status"] == "RESOLVED":
                self.db.execute("DELETE FROM approvals WHERE finding_id=?", (finding.id,))
                self.db.execute("DELETE FROM reviews WHERE finding_id=?", (finding.id,))
            action = "updated"
        self._audit("finding." + action, {"id": finding.id, "control_id": finding.control_id,
            "origin": finding.origin, "evidence_digest": evidence_digest})
        return action

    def get(self, finding_id: str) -> dict | None:
        row = self.db.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        return self._unpack(row) if row else None

    @staticmethod
    def _unpack(row: sqlite3.Row) -> dict:
        data = dict(row)
        data["evidence"] = json.loads(data.pop("evidence_json"))
        return data

    def list_findings(self, status: str | None = None) -> list[dict]:
        if status:
            rows = self.db.execute("SELECT * FROM findings WHERE status=? ORDER BY severity,last_seen DESC",
                                   (status,)).fetchall()
        else:
            rows = self.db.execute("SELECT * FROM findings ORDER BY status,severity,last_seen DESC").fetchall()
        return [self._unpack(row) for row in rows]

    def approve(self, finding_id: str, actor: str, reason: str) -> None:
        finding = self.get(finding_id)
        if not finding or finding["status"] != "OPEN":
            raise ValueError("Finding must exist and be open")
        if not actor.strip() or len(actor) > 128 or len(reason.strip()) < 10 or len(reason) > 1000:
            raise ValueError("Approval requires named actor and reason of at least 10 characters")
        with self.db:
            self.db.execute("""INSERT INTO approvals(finding_id,actor,reason,approved_at,evidence_digest,used)
                VALUES (?,?,?,?,?,0) ON CONFLICT(finding_id) DO UPDATE SET actor=excluded.actor,
                reason=excluded.reason, approved_at=excluded.approved_at,
                evidence_digest=excluded.evidence_digest, used=0""",
                (finding_id, actor.strip(), reason.strip(), utcnow(), finding["evidence_digest"]))
            self._audit("approval.granted", {"id": finding_id, "actor": actor.strip(),
                "evidence_digest": finding["evidence_digest"]})

    def approval(self, finding_id: str) -> dict | None:
        row = self.db.execute("SELECT * FROM approvals WHERE finding_id=?", (finding_id,)).fetchone()
        return dict(row) if row else None

    def record_attempt(self, finding_id: str, actor: str, outcome: str, details: dict, verified: bool = False) -> None:
        with self.db:
            # Approval is single-use: a retry needs an explicit new authorization.
            if outcome != "DRY_RUN":
                self.db.execute("UPDATE approvals SET used=1 WHERE finding_id=?", (finding_id,))
            if verified:
                self.db.execute("UPDATE findings SET status='RESOLVED', resolved_at=? WHERE id=?",
                                (utcnow(), finding_id))
            self._audit("remediation." + outcome.lower(), {"id": finding_id, "actor": actor,
                "verified": verified, "details": details})

    def record_event_once(self, event_id: str, findings: list[Finding]) -> bool:
        """One durable transaction for message ID, findings, and audit rows."""
        if not event_id or len(event_id) > 256:
            raise ValueError("Invalid event identifier")
        if self.db.execute("SELECT 1 FROM processed_events WHERE event_id=?", (event_id,)).fetchone():
            return False
        # sqlite savepoint ensures message dedup and inserts roll back together.
        self.db.execute("SAVEPOINT ingest_event")
        try:
            for finding in findings:
                self.upsert(finding)
            self.db.execute("INSERT INTO processed_events(event_id, received_at) VALUES (?,?)", (event_id, utcnow()))
            self._audit("event.ingested", {"event_id": event_id, "findings": len(findings)})
            self.db.execute("RELEASE SAVEPOINT ingest_event")
            self.db.commit()
        except Exception:
            self.db.execute("ROLLBACK TO SAVEPOINT ingest_event")
            self.db.execute("RELEASE SAVEPOINT ingest_event")
            self.db.rollback()
            raise
        return True

    def review(self, finding_id: str, actor: str, verdict: str, reason: str) -> None:
        if verdict not in ("CONFIRMED", "FALSE_POSITIVE", "ACCEPTED_RISK"):
            raise ValueError("Unsupported review verdict")
        if not self.get(finding_id):
            raise ValueError("Finding not found")
        if not actor.strip() or len(reason.strip()) < 10:
            raise ValueError("Reviewer and meaningful reason required")
        with self.db:
            self.db.execute("""INSERT INTO reviews(finding_id,verdict,actor,reason,reviewed_at)
              VALUES (?,?,?,?,?) ON CONFLICT(finding_id) DO UPDATE SET
              verdict=excluded.verdict,actor=excluded.actor,reason=excluded.reason,
              reviewed_at=excluded.reviewed_at""",
              (finding_id, verdict, actor.strip()[:128], reason.strip()[:1000], utcnow()))
            self._audit("finding.reviewed", {"id": finding_id, "verdict": verdict, "actor": actor.strip()[:128]})

    def record_triage(self, finding_id: str, method: str, latency_ms: float) -> None:
        if not self.get(finding_id):
            raise ValueError("Finding not found")
        if method not in ("RULE_BASED", "AGENT") or not 0 <= latency_ms < 3600000:
            raise ValueError("Invalid triage run")
        with self.db:
            self.db.execute("INSERT INTO triage_runs(finding_id,method,latency_ms,recorded_at) VALUES (?,?,?,?)",
                            (finding_id, method, round(latency_ms, 3), utcnow()))
            self._audit("triage.completed", {"id": finding_id, "method": method,
                                             "latency_ms": round(latency_ms, 3)})

    def metrics(self) -> dict:
        findings = self.list_findings()
        attempts = self.db.execute("SELECT event,payload_json FROM audit WHERE event LIKE 'remediation.%'").fetchall()
        successful = sum(a["event"] == "remediation.success" for a in attempts)
        failed = sum(a["event"] == "remediation.failed" for a in attempts)
        reviews = self.db.execute("SELECT verdict FROM reviews").fetchall()
        triage_times = [r[0] for r in self.db.execute(
            "SELECT latency_ms FROM triage_runs WHERE method='RULE_BASED'").fetchall()]
        resolved_minutes = []
        for f in findings:
            if f["resolved_at"]:
                first = datetime.fromisoformat(f["first_seen"])
                last = datetime.fromisoformat(f["resolved_at"])
                resolved_minutes.append(max(0.0, (last - first).total_seconds() / 60))
        return {
            "total_findings": len(findings), "open_findings": sum(f["status"] == "OPEN" for f in findings),
            "resolved_findings": sum(f["status"] == "RESOLVED" for f in findings),
            "by_severity": {s: sum(f["severity"] == s for f in findings)
                            for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")},
            "remediation_successes": successful, "remediation_failures": failed,
            "remediation_success_rate": round(successful / (successful + failed), 3) if (successful + failed) else None,
            "mean_minutes_to_verified_resolution": round(mean(resolved_minutes), 2) if resolved_minutes else None,
            "total_observations": sum(f["observations"] for f in findings),
            "reviewed_findings": len(reviews),
            "confirmed_false_positives": sum(r["verdict"] == "FALSE_POSITIVE" for r in reviews),
            "reviewed_false_positive_rate": round(sum(r["verdict"] == "FALSE_POSITIVE" for r in reviews) / len(reviews), 3) if reviews else None,
            "rule_based_triage_runs": len(triage_times),
            "mean_rule_based_triage_latency_ms": round(mean(triage_times), 2) if triage_times else None,
            "audit_events": self.db.execute("SELECT COUNT(*) FROM audit").fetchone()[0],
        }

    def verify_audit_chain(self) -> bool:
        previous = "GENESIS"
        for row in self.db.execute("SELECT * FROM audit ORDER BY sequence"):
            if row["previous_hash"] != previous:
                return False
            expected = digest({"at": row["created_at"], "event": row["event"],
                               "payload": row["payload_json"], "previous": previous})
            if expected != row["hash"]:
                return False
            previous = row["hash"]
        return True
