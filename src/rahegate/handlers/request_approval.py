"""Invoked with .waitForTaskToken: persist the pending approval and notify approvers.

The workflow pauses until the approval API calls SendTaskSuccess/Failure, or the task times out.
The task token is stored only in DynamoDB and never sent to humans. The requester comes from the
claimed request record; any requester field in the workflow input is ignored.
"""
from __future__ import annotations

import json

from ..cloud.store import RequestInvalid
from ..cloud.telemetry import emit
from .runtime import get_runtime


def handler(event, context):
    rt = get_runtime()
    finding = rt.store.get_finding(event["finding_id"])
    if not finding or finding["status"] != "OPEN":
        raise ValueError("Finding is no longer open")
    try:
        request = rt.store.claim_request(str(event.get("request_id", "")), finding["finding_id"])
    except RequestInvalid:
        rt.audit.write("request.invalid", {"finding_id": finding["finding_id"],
                                           "request_id": str(event.get("request_id", ""))[:64],
                                           "execution_arn": event.get("execution_arn", "")}, rt.function_name)
        emit("InvalidRequests")
        raise
    approval_id = rt.store.request_approval(finding, event["task_token"], request["requested_by"],
                                            rt.approval_ttl_minutes, event.get("execution_arn", ""))
    details = {"approval_id": approval_id, "finding_id": finding["finding_id"],
               "account_id": finding["account_id"], "resource_id": finding["resource_id"],
               "control_id": finding["control_id"], "severity": finding["severity"],
               "evidence": finding["evidence"], "evidence_digest": finding["evidence_digest"],
               "expires_in_minutes": rt.approval_ttl_minutes}
    rt.audit.write("approval.requested", details, rt.function_name)
    emit("ApprovalsRequested")
    topic = rt.env.get("RAHEGATE_APPROVAL_TOPIC_ARN")
    if topic:
        rt.sns.publish(TopicArn=topic, Subject="RaheGate: approval requested",
                       Message=json.dumps(details, indent=2) + "\n\nReview, then decide with:\n"
                       f"  rahegate cloud-approve --approval-id {approval_id} --reason '...'\n"
                       f"  rahegate cloud-reject  --approval-id {approval_id} --reason '...'\n")
    return {"approval_id": approval_id}
