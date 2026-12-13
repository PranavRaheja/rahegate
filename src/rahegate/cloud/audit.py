"""Append-only audit records in an S3 Object Lock bucket.

The writer role has s3:PutObject only. Bucket default retention (Object Lock) makes each record
immutable for the retention period, so tamper resistance is enforced by AWS rather than by a hash
chain that a database administrator could rewrite.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from hashlib import sha256


class S3AuditSink:
    def __init__(self, s3_client, bucket: str, prefix: str = "audit/"):
        self.s3 = s3_client
        self.bucket = bucket
        self.prefix = prefix

    def write(self, event: str, payload: dict, actor: str) -> str:
        now = datetime.now(timezone.utc)
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        record = {"event": event, "actor": actor, "at": now.isoformat(timespec="milliseconds"),
                  "payload": json.loads(payload_json),
                  "payload_sha256": sha256(payload_json.encode()).hexdigest()}
        key = f"{self.prefix}{now:%Y/%m/%d}/{now:%H%M%S%f}-{event}-{uuid.uuid4().hex[:12]}.json"
        self.s3.put_object(Bucket=self.bucket, Key=key, ContentType="application/json",
                           Body=json.dumps(record, sort_keys=True).encode(), ChecksumAlgorithm="SHA256")
        return key


class MemoryAuditSink:
    """Test double with the same interface."""
    def __init__(self):
        self.records: list[dict] = []

    def write(self, event: str, payload: dict, actor: str) -> str:
        self.records.append({"event": event, "payload": payload, "actor": actor})
        return f"memory/{len(self.records)}"
