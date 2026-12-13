import json
from pathlib import Path
import pytest
from rahegate.detections import detect, PAB_KEYS
from rahegate.remediation import FixtureS3Provider, RemediationDenied, plan, remediate


def setup(tmp_path, snapshot, store):
    state = tmp_path / "fixture.json"
    state.write_text(json.dumps(snapshot))
    provider = FixtureS3Provider(state)
    finding = next(f for f in detect(snapshot) if f.control_id == "S3_PAB_INCOMPLETE")
    store.upsert(finding)
    policy = {"live_remediation_enabled": True, "allowed_control_ids": [finding.control_id],
              "allowed_account_ids": [snapshot["account_id"]], "allowed_s3_buckets": [finding.resource_id],
              "require_bucket_opt_in_tag": False}
    return provider, finding, policy


def execute(store, finding, provider, policy, **extra):
    opts = dict(operator="executor", confirmation=finding.resource_id,
                acknowledge_impact=True, live=False)
    opts.update(extra)
    return remediate(store, finding.id, provider, policy, **opts)


def test_successful_approved_synthetic_remediation(tmp_path, snapshot, store):
    provider, finding, policy = setup(tmp_path, snapshot, store)
    assert not plan(store.get(finding.id), None)["approval_valid"]
    store.approve(finding.id, "reviewer", "Synthetic remediation for security regression test")
    assert execute(store, finding, provider, policy)["verified"]
    assert all(provider.flags(finding.resource_id)[k] for k in PAB_KEYS)
    assert store.get(finding.id)["status"] == "RESOLVED"
    assert store.verify_audit_chain()
    with pytest.raises(RemediationDenied):
        execute(store, finding, provider, policy)


def test_denies_unapproved(tmp_path, snapshot, store):
    provider, finding, policy = setup(tmp_path, snapshot, store)
    with pytest.raises(RemediationDenied, match="approval"):
        execute(store, finding, provider, policy)
    assert provider.flags(finding.resource_id)["BlockPublicAcls"] is False


def test_denies_mismatched_confirmation(tmp_path, snapshot, store):
    provider, finding, policy = setup(tmp_path, snapshot, store)
    store.approve(finding.id, "reviewer", "Safe synthetic remediation approved by test")
    with pytest.raises(RemediationDenied, match="confirmation"):
        execute(store, finding, provider, policy, confirmation="some-other-bucket")


def test_denies_same_approver_and_executor(tmp_path, snapshot, store):
    provider, finding, policy = setup(tmp_path, snapshot, store)
    store.approve(finding.id, "executor", "Safe synthetic remediation approved by test")
    with pytest.raises(RemediationDenied, match="Different"):
        execute(store, finding, provider, policy)


def test_denies_disabled_policy(tmp_path, snapshot, store):
    provider, finding, policy = setup(tmp_path, snapshot, store)
    store.approve(finding.id, "reviewer", "Safe synthetic remediation approved by test")
    policy["live_remediation_enabled"] = False
    with pytest.raises(RemediationDenied, match="disables"):
        execute(store, finding, provider, policy)


def test_denies_wrong_account_or_unallowlisted_resource(tmp_path, snapshot, store):
    provider, finding, policy = setup(tmp_path, snapshot, store)
    store.approve(finding.id, "reviewer", "Safe synthetic remediation approved by test")
    policy["allowed_account_ids"] = ["999900001111"]
    with pytest.raises(RemediationDenied, match="account"):
        execute(store, finding, provider, policy)
    policy["allowed_account_ids"] = [snapshot["account_id"]]
    policy["allowed_s3_buckets"] = []
    with pytest.raises(RemediationDenied, match="allowlisted"):
        execute(store, finding, provider, policy)


def test_denies_missing_opt_in_tag(tmp_path, snapshot, store):
    provider, finding, policy = setup(tmp_path, snapshot, store)
    store.approve(finding.id, "reviewer", "Safe synthetic remediation approved by test")
    policy["require_bucket_opt_in_tag"] = True
    with pytest.raises(RemediationDenied, match="opt-in"):
        execute(store, finding, provider, policy)


def test_failed_verification_consumes_approval(tmp_path, snapshot, store):
    provider, finding, policy = setup(tmp_path, snapshot, store)
    store.approve(finding.id, "reviewer", "Safe synthetic remediation approved by test")
    provider.enable = lambda bucket: None
    result = execute(store, finding, provider, policy)
    assert result["outcome"] == "FAILED"
    assert store.approval(finding.id)["used"] == 1
    assert store.metrics()["remediation_failures"] == 1
    assert store.get(finding.id)["status"] == "OPEN"


def test_only_s3_pab_control_is_remediable(tmp_path, snapshot, store):
    other = next(f for f in detect(snapshot) if f.control_id == "EC2_WORLD_SSH")
    store.upsert(other)
    assert not plan(store.get(other.id), None)["supported"]


def test_approval_expiration_blocks_execution(tmp_path, snapshot, store):
    provider, finding, policy = setup(tmp_path, snapshot, store)
    store.approve(finding.id, "reviewer", "Approved this test with expiry control")
    store.db.execute("UPDATE approvals SET approved_at='2020-01-01T00:00:00+00:00' WHERE finding_id=?",
                     (finding.id,))
    store.db.commit()
    with pytest.raises(RemediationDenied, match="expired"):
        execute(store, finding, provider, policy)
