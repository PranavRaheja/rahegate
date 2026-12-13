"""Scheduled multi-account scan: AssumeRole into each workload account's read-only role."""
from __future__ import annotations

import json
import time

from ..aws_inventory import collect
from ..cloud.telemetry import emit
from ..cross_account import assume_role_session
from ..detections import detect
from ..identity import SYSTEM_SCANNER
from ..models import Finding
from .runtime import get_runtime


def auto_request_eligible(finding: Finding, policy: dict) -> bool:
    return bool(policy.get("live_remediation_enabled") and policy.get("auto_request_approval", True)
                and finding.origin == "aws"
                and finding.control_id in policy.get("allowed_control_ids", [])
                and finding.account_id in policy.get("allowed_account_ids", [])
                and finding.resource_id in policy.get("allowed_s3_buckets", []))


def request_window() -> int:
    return int(time.time() // 3600)


def start_remediation(rt, finding: dict) -> str | None:
    """Name = finding + evidence + hour, so overlapping scans start at most one workflow per hour.

    The approval-state check (approval_blocking) prevents duplicates across hours. The requester is
    recorded server-side; an unused record left by a name collision simply expires.
    """
    name = f"{finding['finding_id']}-{finding['evidence_digest'][:16]}-{request_window()}"
    request_id = rt.store.create_request(finding["finding_id"], SYSTEM_SCANNER, rt.function_name)
    try:
        return rt.sfn.start_execution(
            stateMachineArn=rt.env["RAHEGATE_STATE_MACHINE_ARN"], name=name,
            input=json.dumps({"finding_id": finding["finding_id"], "request_id": request_id}))["executionArn"]
    except rt.sfn.exceptions.ExecutionAlreadyExists:
        return None


def handler(event, context):
    rt = get_runtime()
    summary = []
    for target in rt.targets:
        account = target["account_id"]
        try:
            session = assume_role_session(rt.base_session, rt.scanner_role(account), "rahegate-scanner",
                                          rt.external_id)
        except Exception as exc:
            emit("ScanErrors", 1, Account=account)
            rt.audit.write("scan.assume_role_failed", {"account_id": account, "error_class": type(exc).__name__},
                           rt.function_name)
            summary.append({"account_id": account, "scan_complete": False, "errors": [type(exc).__name__]})
            continue
        for region in target.get("regions", ["us-east-1"]):
            snapshot, errors = collect(session, region=region)
            found = detect(snapshot)
            actions: dict[str, int] = {}
            workflows, skipped = [], {}
            for finding in found:
                action = rt.store.upsert_finding(finding)
                actions[action] = actions.get(action, 0) + 1
                if not auto_request_eligible(finding, rt.policy):
                    continue
                stored = rt.store.get_finding(finding.id)
                blocking = rt.store.approval_blocking(stored)
                if blocking:
                    skipped[blocking] = skipped.get(blocking, 0) + 1
                    continue
                arn = start_remediation(rt, stored)
                if arn:
                    workflows.append(arn)
            result = {"account_id": account, "region": region, "findings": len(found), "actions": actions,
                      "workflows_started": len(workflows), "approval_requests_skipped": skipped,
                      "scan_complete": not errors, "errors": errors}
            rt.audit.write("scan.completed", result, rt.function_name)
            emit("FindingsObserved", len(found), Account=account, Region=region)
            emit("ScanErrors", len(errors), Account=account, Region=region)
            summary.append(result)
    return {"targets": summary, "scan_complete": all(t["scan_complete"] for t in summary)}
