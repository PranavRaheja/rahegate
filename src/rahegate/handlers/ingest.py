"""SQS consumer for Security Hub CSPM ASFF events.

This function's IAM role has no states:StartExecution and no sts:AssumeRole: even a parser
compromise cannot start a remediation. Imported findings are triage input only.
"""
from __future__ import annotations

import json

from ..cloud.telemetry import emit
from ..ingestion import EventFormatError, parse_asff_event
from .runtime import get_runtime


def handler(event, context):
    rt = get_runtime()
    failures = []
    for record in event.get("Records", []):
        message_id = record.get("messageId", "")
        try:
            body = record.get("body", "")
            if len(body) > 1_000_000:
                raise EventFormatError("Oversized SQS event")
            event_id, findings = parse_asff_event(json.loads(body))
            if rt.store.event_seen(event_id):
                emit("DuplicateEvents")
                continue
            # Upserts are idempotent per event_id, so a crash before mark_event is safe to redeliver.
            for finding in findings:
                rt.store.upsert_finding(finding, event_id=event_id)
            rt.store.mark_event(event_id)
            rt.audit.write("event.ingested", {"event_id": event_id, "findings": len(findings),
                                              "origin": "securityhub_cspm", "remediation_allowed": False},
                           rt.function_name)
            emit("ImportedFindings", len(findings))
        except Exception as exc:
            # Partial batch response: only this message is retried, then redriven to the DLQ.
            failures.append({"itemIdentifier": message_id})
            emit("IngestFailures")
            print(json.dumps({"level": "error", "message_id": message_id, "error_class": type(exc).__name__}))
    return {"batchItemFailures": failures}
