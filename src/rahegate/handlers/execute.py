"""The only code path holding write credentials: AssumeRole into the workload remediator role.

Order matters: consume the approval atomically first (single use, even if later checks deny),
then re-check policy and live state, and only then call PutPublicAccessBlock.
"""
from __future__ import annotations

from ..cloud.store import ApprovalConflict
from ..cloud.telemetry import emit
from ..cross_account import assume_role_session
from ..detections import PAB_KEYS
from ..remediation import (AwsS3Provider, RemediationDenied, enforce_policy, live_evidence_digest,
                           observation_is_fresh)
from .runtime import get_runtime


def handler(event, context):
    rt = get_runtime()
    finding_id = str(event["finding_id"])
    approval_id = str(event["approval"]["approval_id"])
    finding = rt.store.get_finding(finding_id)

    def deny(reason: str):
        rt.audit.write("remediation.denied", {"finding_id": finding_id, "approval_id": approval_id,
                                              "reason": reason}, rt.function_name)
        emit("RemediationDenied")
        raise RemediationDenied(reason)

    if not finding or finding["status"] != "OPEN" or finding["origin"] != "aws":
        deny("Finding is not an open, scanner-observed finding")
    try:
        fresh = observation_is_fresh(finding["last_seen"], rt.policy)
    except RemediationDenied as exc:
        deny(str(exc))
    if not fresh:
        deny("Security observation has expired; re-scan before changing anything")
    try:
        approval = rt.store.consume(approval_id, finding_id, finding["evidence_digest"])
    except ApprovalConflict as exc:
        deny(str(exc))
    session = assume_role_session(rt.base_session, rt.remediator_role(finding["account_id"]),
                                  f"rahegate-remediate-{approval_id[:12]}", rt.external_id)
    provider = AwsS3Provider(session, finding["region"])
    bucket = finding["resource_id"]
    try:
        enforce_policy(finding, provider, rt.policy)
    except RemediationDenied as exc:
        deny(str(exc))
    before = provider.flags(bucket)
    result = {"finding_id": finding_id, "approval_id": approval_id, "approver_arn": approval["approver_arn"],
              "evidence_digest": approval["evidence_digest"], "before": {k: before.get(k) for k in PAB_KEYS}}
    if all(before.get(k) is True for k in PAB_KEYS):
        rt.audit.write("remediation.already_compliant", result, rt.function_name)
        return {**result, "changed": False}
    if live_evidence_digest(provider, finding, before) != approval["evidence_digest"]:
        deny("Live configuration changed after approval; re-scan and re-approve")
    provider.enable(bucket)
    rt.audit.write("remediation.applied", result, rt.function_name)
    emit("RemediationApplied")
    return {**result, "changed": True}
