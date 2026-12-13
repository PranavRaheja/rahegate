"""Independent verification: re-read the bucket with the read-only scanner role, not the writer's."""
from __future__ import annotations

from ..cloud.telemetry import emit
from ..cross_account import assume_role_session
from ..detections import PAB_KEYS
from ..remediation import AwsS3Provider
from .runtime import get_runtime


class VerificationPending(RuntimeError):
    """Raised so Step Functions retries with backoff (S3 configuration is eventually consistent)."""


def handler(event, context):
    rt = get_runtime()
    finding = rt.store.get_finding(str(event["finding_id"]))
    if not finding:
        raise ValueError("Finding not found")
    session = assume_role_session(rt.base_session, rt.scanner_role(finding["account_id"]),
                                  "rahegate-verify", rt.external_id)
    after = AwsS3Provider(session, finding["region"]).flags(finding["resource_id"])
    after = {k: after.get(k) for k in PAB_KEYS}
    if not all(v is True for v in after.values()):
        emit("VerificationRetries")
        raise VerificationPending(f"Public access block not yet fully enabled: {after}")
    rt.store.mark_resolved(finding["finding_id"], event["execution"]["evidence_digest"])
    rt.audit.write("remediation.verified", {"finding_id": finding["finding_id"], "after": after,
                                            "approval_id": event["execution"]["approval_id"],
                                            "verified_with": "read-only scanner role"}, rt.function_name)
    emit("RemediationVerified")
    return {"verified": True, "after": after}
