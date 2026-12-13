"""Network posture rules; pure snapshot evaluation."""
from .common import Finding, PAB_KEYS, _finding, _world_open, account_block_state

def evaluate(snapshot: dict, key_age_threshold_days: int = 90) -> list[Finding]:
    findings: list[Finding] = []
    for group in snapshot.get("security_groups", []):
        for port, control, label in [(22, "EC2_WORLD_SSH", "SSH"), (3389, "EC2_WORLD_RDP", "RDP")]:
            ranges = sorted({cidr for permission in group.get("ip_permissions", [])
                             for cidr in _world_open(permission, port)})
            if ranges:
                findings.append(_finding(snapshot, control, group["group_id"], "AwsEc2SecurityGroup",
                    f"Security group permits public {label}",
                    f"Security group ingress allows {label} from the internet. Confirm intended exposure before changing any rule.",
                    "HIGH", {"port": port, "world_open_cidrs": ranges}))

    return findings
