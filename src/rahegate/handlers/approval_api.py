"""Lambda function URL (AuthType AWS_IAM) for human approval decisions.

The approver is the SigV4-verified caller, reduced to an AWS-asserted person (identity.human_identity).
Identity fields in the request body are ignored, and the person who requested a change can never
approve it, whichever role or session they use.
"""
from __future__ import annotations

import json
import re

from ..cloud.store import ApprovalConflict
from ..cloud.telemetry import emit
from ..identity import allowed, human_identity
from .http import BadRequest, caller_arn, json_body, response
from .runtime import get_runtime

APPROVAL_ID = re.compile(r"^[0-9a-f]{32}$")


def handler(event, context):
    rt = get_runtime()
    arn = caller_arn(event)
    person = human_identity(arn, rt.session_name_roles)
    if not allowed(arn, rt.approver_patterns) or person is None:
        rt.audit.write("approval.unauthorized_caller", {"caller": arn}, rt.function_name)
        emit("UnauthorizedApprovalCalls")
        return response(403, {"error": "Caller is not an authorized approver with an AWS-asserted identity"})
    try:
        body = json_body(event)
    except BadRequest as exc:
        return response(exc.status, {"error": str(exc)})
    action = body.get("action")
    if action == "list":
        return response(200, {"caller": arn, "identity": person, "pending": rt.store.pending_approvals()})
    if action not in ("approve", "reject"):
        return response(400, {"error": "action must be list, approve or reject"})
    approval_id = str(body.get("approval_id", ""))
    if not APPROVAL_ID.match(approval_id):
        return response(400, {"error": "Invalid approval_id"})
    try:
        item = rt.store.decide(approval_id, arn, person, action == "approve", str(body.get("reason", "")))
    except ApprovalConflict as exc:
        return response(409, {"error": str(exc)})
    except ValueError as exc:
        return response(400, {"error": str(exc)})
    try:
        if action == "approve":
            rt.sfn.send_task_success(taskToken=item["task_token"],
                                     output=json.dumps({"approval_id": approval_id, "decision": "APPROVED"}))
        else:
            rt.sfn.send_task_failure(taskToken=item["task_token"], error="ApprovalRejected",
                                     cause="Rejected by an authorized approver")
    except Exception as exc:
        code = getattr(exc, "response", {}).get("Error", {}).get("Code", type(exc).__name__)
        rt.audit.write("approval.workflow_unreachable", {"approval_id": approval_id, "code": code}, arn)
        return response(409, {"error": f"Workflow no longer waiting ({code}); re-scan to request again"})
    rt.audit.write(f"approval.{'approved' if action == 'approve' else 'rejected'}",
                   {"approval_id": approval_id, "finding_id": item["finding_id"], "approver_identity": person,
                    "requested_by": item["requested_by"], "evidence_digest": item["evidence_digest"],
                    "reason": item["reason"]}, arn)
    emit("ApprovalDecisions", 1, Decision=action)
    return response(200, {"approval_id": approval_id, "decision": action, "approver": arn, "identity": person})
