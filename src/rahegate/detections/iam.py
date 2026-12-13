"""Iam posture rules; pure snapshot evaluation."""
from .common import Finding, PAB_KEYS, _finding, _world_open, account_block_state

def evaluate(snapshot: dict, key_age_threshold_days: int = 90) -> list[Finding]:
    findings: list[Finding] = []
    for key in snapshot.get("iam_keys", []):
        if key.get("status") != "Active":
            continue
        age = int(key.get("age_days", 0))
        if age > key_age_threshold_days:
            findings.append(_finding(snapshot, "IAM_OLD_ACTIVE_KEY", key["access_key_id"], "AwsIamAccessKey",
                "Active IAM access key exceeds age threshold",
                "Review usage and rotate credential through an approved process; never automatically delete an active key.",
                "MEDIUM", {"age_days": age, "threshold_days": key_age_threshold_days, "user": key.get("user", "unknown")},
                "global"))

    return findings
