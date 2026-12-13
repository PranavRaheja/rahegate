"""DynamoDB-backed findings, approvals and event deduplication.

Security invariants live in DynamoDB condition expressions, so they hold under concurrent Lambdas:
- an approval moves PENDING -> APPROVED|REJECTED -> CONSUMED exactly once;
- an approval can only be consumed for the evidence digest it was granted for, before it expires;
- the approver can never be the person who requested the change;
- the requester is read from a single-use request record written by the scanner or the
  authenticated request API, never from workflow input;
- a finding's origin is immutable, so an imported event can never relabel itself as scanner evidence.
"""
from __future__ import annotations

import json
import time
import uuid

from ..models import Finding, digest, utcnow

PENDING, APPROVED, REJECTED, CONSUMED = "PENDING", "APPROVED", "REJECTED", "CONSUMED"


class ApprovalConflict(RuntimeError):
    """The conditional write failed: approval missing, already decided, expired, consumed or mismatched."""


class RequestInvalid(RuntimeError):
    """The workflow referenced a request record that does not exist, is used, or is for another finding."""


def _conditional_failure(exc: Exception) -> bool:
    return getattr(exc, "response", {}).get("Error", {}).get("Code") == "ConditionalCheckFailedException"


class CloudStore:
    def __init__(self, dynamodb, findings_table: str, approvals_table: str, events_table: str, requests_table: str):
        self.findings = dynamodb.Table(findings_table)
        self.approvals = dynamodb.Table(approvals_table)
        self.events = dynamodb.Table(events_table)
        self.requests = dynamodb.Table(requests_table)

    # ---- findings -------------------------------------------------------------------------------
    def upsert_finding(self, finding: Finding, event_id: str | None = None) -> str:
        """Returns created | changed | unchanged | duplicate_event."""
        evidence_digest = digest(finding.evidence)
        now = utcnow()
        try:
            self.findings.put_item(Item={
                "finding_id": finding.id, "control_id": finding.control_id, "account_id": finding.account_id,
                "region": finding.region, "resource_id": finding.resource_id,
                "resource_type": finding.resource_type, "title": finding.title,
                "description": finding.description, "severity": finding.severity,
                "evidence_json": json.dumps(finding.evidence, sort_keys=True, default=str),
                "evidence_digest": evidence_digest, "origin": finding.origin, "status": "OPEN",
                "first_seen": finding.observed_at, "last_seen": finding.observed_at,
                "opened_at": finding.observed_at, "observations": 1,
                "last_event_id": event_id or "scan", "updated_at": now,
            }, ConditionExpression="attribute_not_exists(finding_id)")
            return "created"
        except Exception as exc:
            if not _conditional_failure(exc):
                raise
        current = self.findings.get_item(Key={"finding_id": finding.id}, ConsistentRead=True)["Item"]
        if current["origin"] != finding.origin:
            raise ValueError("Finding origin is immutable; refusing to relabel provenance")
        reopened = current["status"] == "RESOLVED"
        changed = current["evidence_digest"] != evidence_digest or reopened
        condition = "origin = :origin"
        values = {":origin": finding.origin, ":title": finding.title, ":desc": finding.description,
                  ":sev": finding.severity, ":ev": json.dumps(finding.evidence, sort_keys=True, default=str),
                  ":dig": evidence_digest, ":seen": finding.observed_at, ":open": "OPEN", ":one": 1,
                  ":eid": event_id or "scan", ":now": now}
        if event_id:
            condition += " AND last_event_id <> :eid"
        reopen_clause = ", opened_at=:seen" if reopened else ""
        try:
            self.findings.update_item(
                Key={"finding_id": finding.id},
                UpdateExpression=("SET title=:title, description=:desc, severity=:sev, evidence_json=:ev, "
                                  "evidence_digest=:dig, last_seen=:seen, #s=:open, last_event_id=:eid, "
                                  f"updated_at=:now{reopen_clause} ADD observations :one REMOVE resolved_at"),
                ConditionExpression=condition, ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues=values)
        except Exception as exc:
            if _conditional_failure(exc) and event_id:
                return "duplicate_event"
            raise
        return "changed" if changed else "unchanged"

    def get_finding(self, finding_id: str) -> dict | None:
        item = self.findings.get_item(Key={"finding_id": finding_id}, ConsistentRead=True).get("Item")
        if not item:
            return None
        item = dict(item)
        item["id"] = item["finding_id"]
        item["evidence"] = json.loads(item.pop("evidence_json"))
        item["observations"] = int(item["observations"])
        return item

    def mark_resolved(self, finding_id: str, evidence_digest: str) -> None:
        """Resolve only if nobody re-observed different evidence since the change was approved."""
        self.findings.update_item(
            Key={"finding_id": finding_id},
            UpdateExpression="SET #s=:resolved, resolved_at=:now, updated_at=:now",
            ConditionExpression="#s = :open AND evidence_digest = :dig",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":resolved": "RESOLVED", ":open": "OPEN", ":now": utcnow(),
                                       ":dig": evidence_digest})

    def list_findings(self) -> list[dict]:
        items, kwargs = [], {}
        while True:
            page = self.findings.scan(**kwargs)
            items.extend(page.get("Items", []))
            if "LastEvaluatedKey" not in page:
                return items
            kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]

    # ---- requests -------------------------------------------------------------------------------
    def create_request(self, finding_id: str, requested_by: str, requester_arn: str) -> str:
        """Only the scanner and the authenticated request API hold PutItem on this table."""
        request_id = uuid.uuid4().hex
        self.requests.put_item(Item={
            "request_id": request_id, "finding_id": finding_id, "requested_by": requested_by,
            "requester_arn": requester_arn, "created_at": utcnow(), "used": False,
            "ttl": int(time.time()) + 7 * 86400,
        }, ConditionExpression="attribute_not_exists(request_id)")
        return request_id

    def claim_request(self, request_id: str, finding_id: str) -> dict:
        """Single use: one workflow per request record, and only for the finding it names."""
        try:
            return self.requests.update_item(
                Key={"request_id": str(request_id)},
                UpdateExpression="SET used = :true, claimed_at = :at",
                ConditionExpression="attribute_exists(request_id) AND used = :false AND finding_id = :fid",
                ExpressionAttributeValues={":true": True, ":false": False, ":fid": finding_id, ":at": utcnow()},
                ReturnValues="ALL_NEW")["Attributes"]
        except Exception as exc:
            if _conditional_failure(exc):
                raise RequestInvalid("Unknown, already used, or mismatched request record") from exc
            raise

    # ---- approvals ------------------------------------------------------------------------------
    def request_approval(self, finding: dict, task_token: str, requested_by: str, ttl_minutes: int,
                         execution_arn: str) -> str:
        if not 1 <= ttl_minutes <= 1440:
            raise ValueError("Approval TTL must be 1-1440 minutes")
        approval_id = uuid.uuid4().hex
        now = int(time.time())
        self.approvals.put_item(Item={
            "approval_id": approval_id, "finding_id": finding["finding_id"],
            "evidence_digest": finding["evidence_digest"], "resource_id": finding["resource_id"],
            "account_id": finding["account_id"], "control_id": finding["control_id"],
            "status": PENDING, "task_token": task_token, "requested_by": requested_by,
            "execution_arn": execution_arn, "requested_at": utcnow(), "expires_at": now + ttl_minutes * 60,
            "ttl": now + 30 * 86400,
        }, ConditionExpression="attribute_not_exists(approval_id)")
        return approval_id

    def decide(self, approval_id: str, approver_arn: str, approver_identity: str, approve: bool,
               reason: str) -> dict:
        """`approver_identity` is the AWS-asserted person (identity.human_identity), compared to the requester."""
        if len(reason.strip()) < 10 or len(reason) > 1000:
            raise ValueError("Decision requires a reason of 10-1000 characters")
        try:
            return self.approvals.update_item(
                Key={"approval_id": approval_id},
                UpdateExpression="SET #s=:new, approver_arn=:arn, approver_identity=:who, reason=:why, decided_at=:at",
                ConditionExpression=("attribute_exists(approval_id) AND #s = :pending AND expires_at > :now "
                                     "AND requested_by <> :who"),
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={":new": APPROVED if approve else REJECTED, ":who": approver_identity,
                                           ":arn": approver_arn, ":why": reason.strip(), ":at": utcnow(),
                                           ":pending": PENDING, ":now": int(time.time())},
                ReturnValues="ALL_NEW")["Attributes"]
        except Exception as exc:
            if _conditional_failure(exc):
                raise ApprovalConflict("Approval is not pending, has expired, or approver requested it") from exc
            raise

    def consume(self, approval_id: str, finding_id: str, evidence_digest: str) -> dict:
        """Atomic single use. Two concurrent executors cannot both pass this call."""
        try:
            return self.approvals.update_item(
                Key={"approval_id": approval_id},
                UpdateExpression="SET #s=:consumed, consumed_at=:at REMOVE task_token",
                ConditionExpression=("#s = :approved AND finding_id = :fid AND evidence_digest = :dig "
                                     "AND expires_at > :now"),
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={":consumed": CONSUMED, ":approved": APPROVED, ":fid": finding_id,
                                           ":dig": evidence_digest, ":now": int(time.time()), ":at": utcnow()},
                ReturnValues="ALL_NEW")["Attributes"]
        except Exception as exc:
            if _conditional_failure(exc):
                raise ApprovalConflict("Approval missing, unapproved, expired, consumed or for other evidence") from exc
            raise

    def approval_blocking(self, finding: dict) -> str | None:
        """Why a new approval request would be redundant, or None if one should be requested.

        Same evidence only: a still-open PENDING/APPROVED request, or a REJECTED decision made since
        the finding (re)opened. An expired request does not block, so expiry leads to a new request.
        """
        from boto3.dynamodb.conditions import Key

        now = int(time.time())
        opened_at = finding.get("opened_at") or finding["first_seen"]
        kwargs = {"IndexName": "by_finding", "KeyConditionExpression": Key("finding_id").eq(finding["finding_id"])}
        while True:
            page = self.approvals.query(**kwargs)
            for item in page.get("Items", []):
                if item["evidence_digest"] != finding["evidence_digest"]:
                    continue
                if item["status"] in (PENDING, APPROVED) and int(item["expires_at"]) > now:
                    return item["status"]
                if item["status"] == REJECTED and item["requested_at"] >= opened_at:
                    return REJECTED
            if "LastEvaluatedKey" not in page:
                return None
            kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]

    def pending_approvals(self) -> list[dict]:
        """Lab-scale scan. Task tokens are capabilities and are never returned."""
        items, kwargs = [], {"FilterExpression": "#s = :p", "ExpressionAttributeNames": {"#s": "status"},
                             "ExpressionAttributeValues": {":p": PENDING}}
        while True:
            page = self.approvals.scan(**kwargs)
            items.extend(page.get("Items", []))
            if "LastEvaluatedKey" not in page:
                break
            kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
        now = int(time.time())
        return [{k: (int(v) if k == "expires_at" else v) for k, v in item.items() if k not in ("task_token", "ttl")}
                for item in items if int(item["expires_at"]) > now]

    # ---- event dedup ----------------------------------------------------------------------------
    def event_seen(self, event_id: str) -> bool:
        return "Item" in self.events.get_item(Key={"event_id": event_id}, ConsistentRead=True)

    def mark_event(self, event_id: str) -> bool:
        if not event_id or len(event_id) > 256:
            raise ValueError("Invalid event identifier")
        try:
            self.events.put_item(Item={"event_id": event_id, "received_at": utcnow(),
                                       "ttl": int(time.time()) + 14 * 86400},
                                 ConditionExpression="attribute_not_exists(event_id)")
            return True
        except Exception as exc:
            if _conditional_failure(exc):
                return False
            raise
