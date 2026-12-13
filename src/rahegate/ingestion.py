"""Security Hub CSPM ASFF event translation.

Enhanced Security Hub OCSF `Findings Imported V2` is intentionally not yet supported.
All externally supplied finding data is untrusted, and cannot authorize remediation.
"""
from __future__ import annotations

import json
from .models import Finding, digest


class EventFormatError(ValueError):
    pass


def parse_asff_event(event: dict) -> tuple[str, list[Finding]]:
    if event.get("source") != "aws.securityhub" or event.get("detail-type") != "Security Hub Findings - Imported":
        raise EventFormatError("Expected Security Hub CSPM ASFF imported event (not OCSF/V2)")
    details = event.get("detail", {})
    if not isinstance(details, dict):
        raise EventFormatError("Event detail must be an object")
    raw = details.get("findings", [])
    if not isinstance(raw, list) or len(raw) > 500:
        raise EventFormatError("Expected up to 500 findings")
    event_id = str(event.get("id", ""))
    if not event_id:
        event_id = digest(event)[:64]
    findings = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        compliance = entry.get("Compliance") or {}
        severity_data = entry.get("Severity") or {}
        if not isinstance(compliance, dict) or not isinstance(severity_data, dict):
            continue
        if compliance.get("Status") in ("PASSED", "NOT_AVAILABLE"):
            continue
        resources = entry.get("Resources", [])
        if not isinstance(resources, list) or not resources:
            continue
        account_id = str(entry.get("AwsAccountId", ""))
        region = str(entry.get("Region") or event.get("region", ""))
        if not account_id or not region:
            continue
        severity = str(severity_data.get("Label", "MEDIUM")).upper()
        if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"):
            severity = "MEDIUM"
        control = str(compliance.get("SecurityControlId") or "UNMAPPED")[:80]
        control_id = "ASFF_" + control
        for resource in resources[:20]:
            if not isinstance(resource, dict) or not resource.get("Id"):
                continue
            # Metadata only: do not copy sensitive provider descriptions, custom fields or evidence blobs.
            findings.append(Finding(
                control_id=control_id, account_id=account_id, region=region,
                resource_id=str(resource["Id"])[:512], resource_type=str(resource.get("Type", "AwsResource"))[:100],
                title=str(entry.get("Title", "Security Hub imported finding"))[:200],
                description="Imported Security Hub CSPM finding; verify resource state before remediation.",
                severity=severity, evidence={"external_finding_id": str(entry.get("Id", ""))[:300],
                    "compliance_status": str(compliance.get("Status", "UNKNOWN"))[:24]},
                origin="securityhub_cspm"))
    return event_id, findings


def poll_sqs(queue_url: str, region: str, store, max_messages: int = 10, wait_seconds: int = 2) -> dict:
    """At-least-once consumer. Delete only after successful durable ingest."""
    import boto3
    client = boto3.client("sqs", region_name=region)
    received = client.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=max_messages,
                                      WaitTimeSeconds=wait_seconds, MessageSystemAttributeNames=["ApproximateReceiveCount"])
    result = {"processed": 0, "duplicates": 0, "invalid": 0}
    for message in received.get("Messages", []):
        try:
            if len(message.get("Body", "")) > 1000000:
                raise EventFormatError("Oversized SQS event")
            payload = json.loads(message["Body"])
            event_id, findings = parse_asff_event(payload)
            if store.record_event_once(event_id, findings):
                result["processed"] += 1
            else:
                result["duplicates"] += 1
            client.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])
        except (ValueError, TypeError, KeyError, AttributeError):
            # Poison messages are retried then delivered to the configured DLQ.
            result["invalid"] += 1
    return result
