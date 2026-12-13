"""Database posture rules; pure snapshot evaluation."""
from .common import Finding, PAB_KEYS, _finding, _world_open, account_block_state

def evaluate(snapshot: dict, key_age_threshold_days: int = 90) -> list[Finding]:
    findings: list[Finding] = []
    for instance in snapshot.get("rds_instances", []):
        if instance.get("publicly_accessible") is True:
            findings.append(_finding(snapshot, "RDS_PUBLIC_ACCESS", instance["db_instance_id"], "AwsRdsDbInstance",
                "RDS database has public accessibility enabled",
                "Public accessibility increases exposure but does not alone prove internet reachability.",
                "MEDIUM", {"publicly_accessible": True, "engine": instance.get("engine", "unknown")}))

    return findings
