"""S3 posture rules; pure snapshot evaluation."""
from .common import Finding, PAB_KEYS, _finding, _world_open, account_block_state

def evaluate(snapshot: dict, key_age_threshold_days: int = 90) -> list[Finding]:
    findings: list[Finding] = []
    account_state = account_block_state(snapshot)
    if account_state == "INCOMPLETE":
        config = snapshot["account_public_access_block"]
        findings.append(_finding(snapshot, "S3_ACCOUNT_PAB_INCOMPLETE", f"account:{snapshot['account_id']}",
            "AwsAccount", "Account-level S3 public access block is incomplete",
            "Account-wide guardrail is not fully enabled; every bucket relies on its own settings. "
            "Never auto-remediated: the blast radius is the whole account.",
            "HIGH", {"missing_flags": [k for k in PAB_KEYS if config.get(k) is not True]}, "global"))
    for bucket in snapshot.get("s3_buckets", []):
        config = bucket.get("public_access_block") or {}
        missing = [k for k in PAB_KEYS if config.get(k) is not True]
        if missing:
            mitigated = account_state == "ENABLED"
            findings.append(_finding(snapshot, "S3_PAB_INCOMPLETE", bucket["name"], "AwsS3Bucket",
                "S3 public access block is incomplete",
                ("Bucket-level flags are incomplete but the account-level block is fully enabled, so the "
                 "account setting currently mitigates exposure; fixing the bucket adds defense in depth."
                 if mitigated else
                 "One or more bucket-level public access block flags are not enabled; this alone does not "
                 "prove public exposure."),
                "LOW" if mitigated else "HIGH",
                {"missing_flags": missing, "configured_flags": [k for k in PAB_KEYS if k not in missing],
                 "account_level_block": account_state},
                bucket.get("region")))

    return findings
