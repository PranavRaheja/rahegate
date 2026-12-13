"""Bounded, deterministic analytics for a single JSON CloudTrail Records batch."""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import perf_counter
import json
import re

MAX_RECORDS = 10_000
MAX_BYTES = 10_000_000
IAM_CHANGES = {"AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy",
               "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy", "CreatePolicyVersion",
               "SetDefaultPolicyVersion", "UpdateAssumeRolePolicy"}
DENIED = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Client.UnauthorizedOperation"}


@dataclass(frozen=True)
class Event:
    account: str
    region: str
    id: str
    time: datetime
    service: str
    name: str
    actor: str
    identity_type: str
    error: str


def _text(value, maximum=512):
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise ValueError("Missing or invalid text field")
    return value


def normalize(raw: dict) -> Event | None:
    if not isinstance(raw, dict):
        raise ValueError("Record must be an object")
    if raw.get("eventType") != "AwsApiCall" or raw.get("eventCategory", "Management") != "Management":
        return None
    identity = raw.get("userIdentity")
    if not isinstance(identity, dict):
        raise ValueError("Missing userIdentity")
    account = _text(raw.get("recipientAccountId") or identity.get("accountId"), 12)
    if not re.fullmatch(r"[0-9]{12}", account):
        raise ValueError("Invalid account ID")
    identity_type = _text(identity.get("type"), 64)
    # Do not use source IP as identity, or merge distinct role sessions.
    actor = _text(identity.get("arn") or identity.get("principalId") or
                  (f"root:{account}" if identity_type == "Root" else None))
    iso = _text(raw.get("eventTime"), 64)
    time = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    if time.tzinfo is None:
        raise ValueError("eventTime must have a timezone")
    error = raw.get("errorCode", "")
    if not isinstance(error, str) or len(error) > 256:
        raise ValueError("Invalid errorCode")
    return Event(account, _text(raw.get("awsRegion"), 64), _text(raw.get("eventID"), 128),
                 time.astimezone(timezone.utc), _text(raw.get("eventSource"), 128),
                 _text(raw.get("eventName"), 128), actor, identity_type, error)


def _alert(rule, severity, reason, events):
    first, last = events[0], events[-1]
    return {"rule": rule, "severity": severity, "reason": reason, "account": first.account,
            "actor": first.actor, "first_seen": first.time.isoformat(), "last_seen": last.time.isoformat(),
            "event_ids": [e.id for e in events], "event_names": [e.name for e in events],
            "regions": sorted({e.region for e in events}), "remediation_allowed": False}


def analyze(payload: dict) -> dict:
    started = perf_counter()
    records = payload.get("Records") if isinstance(payload, dict) else None
    if not isinstance(records, list) or len(records) > MAX_RECORDS:
        raise ValueError("Expected a CloudTrail Records array, at most 10,000 records")
    unique = {}
    duplicates = invalid = ignored = 0
    for raw in records:
        try:
            event = normalize(raw)
        except (ValueError, TypeError, OverflowError):
            invalid += 1
            continue
        if event is None:
            ignored += 1
            continue
        key = (event.account, event.id)
        if key in unique:
            if unique[key] != event:
                raise ValueError("Conflicting CloudTrail record for same account/eventID")
            duplicates += 1
        else:
            unique[key] = event
    ordered = sorted(unique.values(), key=lambda e: (e.time, e.account, e.id))
    alerts = []
    denied = defaultdict(deque)
    for event in ordered:
        if not event.error:
            if event.identity_type == "Root":
                alerts.append(_alert("CT_ROOT_API", "HIGH", "Successful root API activity; verify expected use.", [event]))
            if event.service == "iam.amazonaws.com" and event.name in IAM_CHANGES:
                alerts.append(_alert("CT_IAM_POLICY_CHANGE", "HIGH", "Successful sensitive IAM policy change; inspect policy and change ticket.", [event]))
            if event.service == "cloudtrail.amazonaws.com" and event.name in {"StopLogging", "DeleteTrail"}:
                alerts.append(_alert("CT_LOGGING_CHANGE", "HIGH", "Successful logging disruption; confirm authorization and coverage.", [event]))
        if event.service == "iam.amazonaws.com" and event.error in DENIED:
            window = denied[(event.account, event.actor)]
            while window and event.time - window[0].time > timedelta(minutes=5):
                window.popleft()
            window.append(event)
            if len(window) == 3:
                alerts.append(_alert("CT_IAM_DENIED_BURST", "MEDIUM", "Three denied IAM API calls by the same actor/account within five minutes.", list(window)))
                window.clear()  # disjoint threshold groups; duplicates cannot inflate count
    return {"schema_version": 1, "mode": "offline_cloudtrail", "records_received": len(records),
            "unique_events": len(ordered), "duplicates": duplicates, "invalid": invalid, "ignored": ignored,
            "alert_count": len(alerts), "alerts": alerts,
            "elapsed_ms": round((perf_counter() - started) * 1000, 4),
            "scope": "Single offline batch; unverified input provenance; triage only; no AWS calls or writes. Alerts are investigation signals, not confirmed compromises."}


def analyze_file(path: str | Path) -> dict:
    with Path(path).open("rb") as f:
        data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("CloudTrail JSON exceeds 10 MB limit")
    return analyze(json.loads(data))
