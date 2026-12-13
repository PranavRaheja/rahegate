"""First workflow step: static eligibility from stored state and policy. No AWS resource access."""
from __future__ import annotations

from ..remediation import RemediationDenied, observation_is_fresh, plan
from .runtime import get_runtime


def handler(event, context):
    rt = get_runtime()
    finding = rt.store.get_finding(str(event.get("finding_id", "")))
    if not finding:
        return {"eligible": False, "reasons": ["finding_not_found"]}
    policy = rt.policy
    try:
        fresh = observation_is_fresh(finding["last_seen"], policy)
    except RemediationDenied:
        fresh = False
    checks = {
        "finding_open": finding["status"] == "OPEN",
        "observation_fresh": fresh,
        "control_supported": plan(finding, None)["supported"],
        "scanner_origin": finding["origin"] == "aws",
        "policy_enabled": bool(policy.get("live_remediation_enabled")),
        "control_allowlisted": finding["control_id"] in policy.get("allowed_control_ids", []),
        "account_allowlisted": finding["account_id"] in policy.get("allowed_account_ids", []),
        "resource_allowlisted": finding["resource_id"] in policy.get("allowed_s3_buckets", []),
    }
    reasons = [name for name, ok in checks.items() if not ok]
    result = {"eligible": not reasons, "reasons": reasons, "finding_id": finding["finding_id"],
              "account_id": finding["account_id"], "region": finding["region"],
              "resource_id": finding["resource_id"], "control_id": finding["control_id"],
              "severity": finding["severity"], "evidence_digest": finding["evidence_digest"]}
    rt.audit.write("workflow.preflight", result, rt.function_name)
    return result
