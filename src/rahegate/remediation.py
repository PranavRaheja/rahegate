"""One deliberately narrow remediation: enable all four S3 bucket public access block flags.

No IAM, SG, RDS or CloudTrail mutation exists here. No agent can invoke this module.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from .detections import PAB_KEYS, detect
from .models import digest


class RemediationDenied(RuntimeError):
    pass


class AwsS3Provider:
    """Uses boto3 credentials only when a human or the approval-gated workflow executes remediation."""
    def __init__(self, session, region: str):
        self.session = session
        self.region = region
        self.s3 = session.client("s3", region_name=region)
        self._account_id: str | None = None

    def account_id(self) -> str:
        if self._account_id is None:
            self._account_id = self.session.client("sts").get_caller_identity()["Account"]
        return self._account_id

    def account_flags(self) -> dict | None:
        try:
            return self.session.client("s3control", region_name=self.region).get_public_access_block(
                AccountId=self.account_id()).get("PublicAccessBlockConfiguration", {})
        except Exception as exc:
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
            if code in ("NoSuchPublicAccessBlockConfiguration", "NoSuchPublicAccessBlockConfigurationException"):
                return {}
            raise

    def flags(self, bucket: str) -> dict:
        try:
            return self.s3.get_public_access_block(Bucket=bucket, ExpectedBucketOwner=self.account_id()).get("PublicAccessBlockConfiguration", {})
        except Exception as exc:
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
            if code in ("NoSuchPublicAccessBlockConfiguration", "NoSuchPublicAccessBlockConfigurationException"):
                return {}
            raise

    def tags(self, bucket: str) -> dict:
        try:
            return {tag["Key"]: tag["Value"] for tag in
                    self.s3.get_bucket_tagging(Bucket=bucket, ExpectedBucketOwner=self.account_id()).get("TagSet", [])}
        except Exception as exc:
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
            if code == "NoSuchTagSet":
                return {}
            raise

    def enable(self, bucket: str) -> None:
        self.s3.put_public_access_block(Bucket=bucket, ExpectedBucketOwner=self.account_id(),
            PublicAccessBlockConfiguration={key: True for key in PAB_KEYS})


class FixtureS3Provider:
    """Mutates only a synthetic JSON file, never AWS. Used for integration demonstration."""
    def __init__(self, state_file: str | Path):
        self.path = Path(state_file)
        self.state = json.loads(self.path.read_text(encoding="utf-8"))

    def account_id(self) -> str:
        return self.state["account_id"]

    def _bucket(self, name: str) -> dict:
        return next(bucket for bucket in self.state["s3_buckets"] if bucket["name"] == name)

    def flags(self, bucket: str) -> dict:
        return self._bucket(bucket)["public_access_block"].copy()

    def tags(self, bucket: str) -> dict:
        return self._bucket(bucket).get("tags", {})

    def account_flags(self) -> dict | None:
        return self.state.get("account_public_access_block")

    def enable(self, bucket: str) -> None:
        self._bucket(bucket)["public_access_block"] = {key: True for key in PAB_KEYS}
        self.path.write_text(json.dumps(self.state, indent=2) + "\n", encoding="utf-8")


def live_evidence_digest(provider, finding: dict, bucket_flags: dict) -> str | None:
    """Re-derive the finding's evidence from live state through the same detection code as the scanner.

    Returns None when the live bucket no longer violates the control.
    """
    snapshot = {"account_id": finding["account_id"], "region": finding["region"], "origin": finding["origin"],
                "account_public_access_block": provider.account_flags(),
                "s3_buckets": [{"name": finding["resource_id"], "region": finding["region"],
                                "public_access_block": bucket_flags}]}
    for live in detect(snapshot):
        if live.control_id == finding["control_id"] and live.resource_id == finding["resource_id"]:
            return digest(live.evidence)
    return None


def observation_is_fresh(last_seen: str, policy: dict) -> bool:
    max_hours = int(policy.get("max_finding_age_hours", 24))
    if not 1 <= max_hours <= 168:
        raise RemediationDenied("Unsafe observation expiration policy")
    try:
        observed = datetime.fromisoformat(last_seen)
    except (TypeError, ValueError) as exc:
        raise RemediationDenied("Invalid observation timestamp") from exc
    return datetime.now(timezone.utc) - observed <= timedelta(hours=max_hours)


def enforce_policy(finding: dict, provider, policy: dict) -> None:
    """Deterministic allowlist gate shared by the local CLI and the cloud execute function."""
    if not policy.get("live_remediation_enabled", False):
        raise RemediationDenied("Policy disables state-changing remediation")
    if finding["control_id"] not in policy.get("allowed_control_ids", []):
        raise RemediationDenied("Control is not allowlisted")
    if provider.account_id() != finding["account_id"] or finding["account_id"] not in policy.get("allowed_account_ids", []):
        raise RemediationDenied("AWS account does not match authorized allowlist")
    bucket = finding["resource_id"]
    if bucket not in policy.get("allowed_s3_buckets", []):
        raise RemediationDenied("Bucket not explicitly allowlisted")
    if policy.get("require_bucket_opt_in_tag", True):
        tags = provider.tags(bucket)
        if tags.get(policy.get("opt_in_tag_key", "RaheGateAllowRemediate")) != policy.get("opt_in_tag_value", "true"):
            raise RemediationDenied("Bucket lacks explicit remediation opt-in tag")


def apply_public_access_block(provider, bucket: str, before: dict) -> dict:
    provider.enable(bucket)
    after = provider.flags(bucket)
    return {"verified": all(after.get(k) is True for k in PAB_KEYS),
            "before": {k: before.get(k) for k in PAB_KEYS},
            "after": {k: after.get(k) for k in PAB_KEYS}}


def plan(finding: dict, approval: dict | None) -> dict:
    supported = (finding["control_id"] == "S3_PAB_INCOMPLETE"
                 and finding["resource_type"] == "AwsS3Bucket"
                 and finding["origin"] in ("aws", "fixture")
                 and finding["status"] == "OPEN")
    valid_approval = bool(approval and not approval["used"]
                          and approval["evidence_digest"] == finding["evidence_digest"])
    return {"finding_id": finding["id"], "resource": finding["resource_id"],
            "control_id": finding["control_id"], "supported": supported,
            "approval_valid": valid_approval, "proposed_action": "Set all four S3 Public Access Block flags to true",
            "potential_impact": "May disrupt intentional public website hosting or cross-account integrations",
            "will_execute": False}


def remediate(store, finding_id: str, provider, policy: dict, operator: str,
              confirmation: str, acknowledge_impact: bool, live: bool = False) -> dict:
    finding = store.get(finding_id)
    if not finding:
        raise RemediationDenied("Unknown finding")
    approval = store.approval(finding_id)
    summary = plan(finding, approval)
    if not summary["supported"]:
        raise RemediationDenied("Remediation unsupported for finding origin/control/status")
    if not summary["approval_valid"]:
        raise RemediationDenied("Missing, stale or previously consumed approval")
    # Timebound authorization: stale approvals or observations cannot authorize a write.
    try:
        approved_at = datetime.fromisoformat(approval["approved_at"])
        observed_at = datetime.fromisoformat(finding["last_seen"])
    except (ValueError, TypeError) as exc:
        raise RemediationDenied("Invalid approval or observation timestamp") from exc
    now = datetime.now(timezone.utc)
    max_approval_age = int(policy.get("approval_ttl_minutes", 60))
    max_observation_age = int(policy.get("max_finding_age_hours", 24))
    if not 1 <= max_approval_age <= 1440 or not 1 <= max_observation_age <= 168:
        raise RemediationDenied("Unsafe approval/observation expiration policy")
    if (now - approved_at > timedelta(minutes=max_approval_age)
            or now - observed_at > timedelta(hours=max_observation_age)
            or approved_at > now + timedelta(minutes=2)):
        raise RemediationDenied("Approval or security observation has expired")
    if not operator.strip() or approval["actor"].casefold() == operator.strip().casefold():
        raise RemediationDenied("Different named approver and operator required (local demo only)")
    if not acknowledge_impact or confirmation != finding["resource_id"]:
        raise RemediationDenied("Exact resource confirmation and disruption acknowledgement required")
    if live and finding["origin"] != "aws":
        raise RemediationDenied("Only freshly observed AWS-scanned findings are eligible for live AWS changes")
    if not live and not isinstance(provider, FixtureS3Provider):
        raise RemediationDenied("Only synthetic fixtures are eligible for local simulation")
    if live and not isinstance(provider, AwsS3Provider):
        raise RemediationDenied("Live AWS requires an AWS provider")
    enforce_policy(finding, provider, policy)
    bucket = finding["resource_id"]
    try:
        # Critical TOCTOU protection: always inspect authoritative state directly.
        before = provider.flags(bucket)
        if all(before.get(k) is True for k in PAB_KEYS):
            store.record_attempt(finding_id, operator, "SUCCESS", {"already_compliant": True}, verified=True)
            return {"outcome": "SUCCESS", "already_compliant": True, "verified": True}
        if live_evidence_digest(provider, finding, before) != approval["evidence_digest"]:
            store.record_attempt(finding_id, operator, "DENIED", {"reason": "live_state_changed_after_approval"})
            raise RemediationDenied("Live configuration changed after approval; re-scan and re-approve")
        result = apply_public_access_block(provider, bucket, before)
        details = {"before": result["before"], "after": result["after"]}
        verified = result["verified"]
        store.record_attempt(finding_id, operator, "SUCCESS" if verified else "FAILED", details, verified=verified)
        return {"outcome": "SUCCESS" if verified else "FAILED", "verified": verified,
                "before": details["before"], "after": details["after"]}
    except RemediationDenied:
        raise
    except Exception as exc:
        # Do not log exception contents; AWS errors may include sensitive resource metadata.
        store.record_attempt(finding_id, operator, "FAILED", {"error_class": type(exc).__name__})
        raise
