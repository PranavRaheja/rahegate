"""Composable resource posture rules. No network or write side effects."""
from .common import PAB_KEYS, account_block_state, _world_open, Finding
from . import s3, network, iam, database, logging

RULE_MODULES = (s3, network, iam, database, logging)


def detect(snapshot: dict, key_age_threshold_days: int = 90) -> list[Finding]:
    """Evaluate independent rule families over one normalized snapshot."""
    if not snapshot.get("account_id") or not snapshot.get("region"):
        raise ValueError("Snapshot requires account_id and region")
    return [finding for family in RULE_MODULES
            for finding in family.evaluate(snapshot, key_age_threshold_days)]
