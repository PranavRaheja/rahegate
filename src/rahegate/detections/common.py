"""Deterministic policy checks over a normalized resource snapshot.

These are posture findings, not proof that resources are exploitable.
"""
from __future__ import annotations

from datetime import datetime, timezone
from ipaddress import ip_network
from ..models import Finding

PAB_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def _finding(snapshot: dict, control: str, resource: str, kind: str,
             title: str, desc: str, severity: str, evidence: dict, region: str | None = None) -> Finding:
    return Finding(control_id=control, account_id=snapshot["account_id"],
                   region=region or snapshot["region"], resource_id=resource,
                   resource_type=kind, title=title, description=desc,
                   severity=severity, evidence=evidence,
                   origin=snapshot.get("origin", "scanner"))


def _world_open(permission: dict, port: int) -> list[str]:
    """Identify true world-open IPv4/IPv6 ingress, including all-protocol rules."""
    protocol = str(permission.get("IpProtocol", ""))
    if protocol not in ("tcp", "6", "-1"):
        return []
    if protocol != "-1":
        low, high = permission.get("FromPort"), permission.get("ToPort")
        if not isinstance(low, int) or not isinstance(high, int) or not low <= port <= high:
            return []
    results = []
    for item in permission.get("IpRanges", []):
        cidr = item.get("CidrIp", "")
        try:
            if cidr and ip_network(cidr, strict=False).prefixlen == 0:
                results.append(cidr)
        except ValueError:
            continue
    for item in permission.get("Ipv6Ranges", []):
        cidr = item.get("CidrIpv6", "")
        try:
            if cidr and ip_network(cidr, strict=False).prefixlen == 0:
                results.append(cidr)
        except ValueError:
            continue
    return results


def account_block_state(snapshot: dict) -> str:
    """UNKNOWN when the account-level setting was not collected; never assume it is enabled."""
    config = snapshot.get("account_public_access_block")
    if config is None:
        return "UNKNOWN"
    return "ENABLED" if all(config.get(k) is True for k in PAB_KEYS) else "INCOMPLETE"


