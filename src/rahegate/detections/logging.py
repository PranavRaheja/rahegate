"""Logging posture rules; pure snapshot evaluation."""
from .common import Finding, PAB_KEYS, _finding, _world_open, account_block_state

def evaluate(snapshot: dict, key_age_threshold_days: int = 90) -> list[Finding]:
    findings: list[Finding] = []
    trails = snapshot.get("cloudtrail_trails")
    if trails is not None and not any(t.get("is_multi_region") for t in trails):
        findings.append(_finding(snapshot, "CLOUDTRAIL_NO_MULTI_REGION", f"account:{snapshot['account_id']}",
            "AwsAccount", "No multi-Region CloudTrail trail found in scanned scope",
            "Review organization trails, trails in other Regions, and CloudTrail Lake before interpreting as a logging gap.",
            "MEDIUM", {"trails_checked": len(trails)}))
    return findings
