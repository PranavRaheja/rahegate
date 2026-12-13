"""Lambda function URL (AuthType AWS_IAM) for manually requesting a remediation approval.

The requester is the SigV4-verified caller, recorded in a single-use request record before the
workflow starts. The workflow reads the requester from that record, never from its own input, so a
direct StartExecution cannot claim to be someone else.
"""
from __future__ import annotations

import json
import re
import time

from ..cloud.telemetry import emit
from ..identity import allowed, human_identity
from .http import BadRequest, caller_arn, json_body, response
from .runtime import get_runtime

FINDING_ID = re.compile(r"^[0-9a-f]{24}$")


def handler(event, context):
    rt = get_runtime()
    arn = caller_arn(event)
    person = human_identity(arn, rt.session_name_roles)
    if not allowed(arn, rt.requester_patterns) or person is None:
        rt.audit.write("request.unauthorized_caller", {"caller": arn}, rt.function_name)
        emit("UnauthorizedRequestCalls")
        return response(403, {"error": "Caller is not an authorized requester with an AWS-asserted identity"})
    try:
        body = json_body(event)
    except BadRequest as exc:
        return response(exc.status, {"error": str(exc)})
    finding_id = str(body.get("finding_id", ""))
    if not FINDING_ID.match(finding_id):
        return response(400, {"error": "Invalid finding_id"})
    if not rt.store.get_finding(finding_id):
        return response(404, {"error": "Finding not found"})
    request_id = rt.store.create_request(finding_id, person, arn)
    execution = rt.sfn.start_execution(
        stateMachineArn=rt.env["RAHEGATE_STATE_MACHINE_ARN"], name=f"{finding_id}-req-{request_id[:12]}",
        input=json.dumps({"finding_id": finding_id, "request_id": request_id}))
    rt.audit.write("request.created", {"request_id": request_id, "finding_id": finding_id,
                                       "requested_by": person, "at": int(time.time())}, arn)
    emit("ManualRequests")
    return response(200, {"request_id": request_id, "execution_arn": execution["executionArn"],
                          "requested_by": person,
                          "note": "You cannot approve this request yourself; a different approver must."})
