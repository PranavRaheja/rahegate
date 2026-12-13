# EC2_WORLD_SSH: publicly accessible SSH

## Investigation
Check TCP port 22 IPv4/IPv6 ingress, VPC routing, attached resources, and whether the rule is intentionally used. Identify alternative access through SSM Session Manager or VPN.

## Remediation
Manual-only for this release. Replace 0.0.0.0/0 and ::/0 with approved trusted CIDRs or use SSM where feasible. Do not remove access without validating an alternative management path.

## Verification
Re-read the security group ingress rules. Validate intended access and absence of world-open SSH.
