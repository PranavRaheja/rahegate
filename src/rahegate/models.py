"""Canonical finding model. Keep provider event schemas outside the core engine."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
import json

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def fingerprint(control_id: str, account_id: str, region: str, resource_id: str) -> str:
    raw = json.dumps([control_id, account_id, region, resource_id], separators=(",", ":"))
    return sha256(raw.encode("utf-8")).hexdigest()[:24]


def digest(data: object) -> str:
    return sha256(json.dumps(data, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


@dataclass(frozen=True)
class Finding:
    control_id: str
    account_id: str
    region: str
    resource_id: str
    resource_type: str
    title: str
    description: str
    severity: str
    evidence: dict = field(default_factory=dict)
    origin: str = "scanner"
    observed_at: str = field(default_factory=utcnow)
    id: str = ""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError("Unsupported severity")
        for value in (self.control_id, self.account_id, self.region, self.resource_id):
            if not isinstance(value, str) or not value or len(value) > 512:
                raise ValueError("Invalid finding identifier")
        for value in (self.title, self.description):
            if len(value) > 4096:
                raise ValueError("Finding text exceeds limit")
        if len(json.dumps(self.evidence, default=str)) > 65536:
            raise ValueError("Oversized evidence")
        if not self.id:
            object.__setattr__(self, "id", fingerprint(self.control_id, self.account_id, self.region, self.resource_id))

    def to_dict(self) -> dict:
        return asdict(self)
