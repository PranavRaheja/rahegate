from dataclasses import replace
import sqlite3
from rahegate.detections import detect


def test_upsert_dedup_observations(store, snapshot):
    finding = detect(snapshot)[0]
    assert store.upsert(finding) == "created"
    assert store.upsert(finding) == "updated"
    assert store.get(finding.id)["observations"] == 2
    assert store.metrics()["total_findings"] == 1


def test_approval_is_bound_to_evidence(store, snapshot):
    finding = detect(snapshot)[0]
    store.upsert(finding)
    store.approve(finding.id, "reviewer", "Reviewed risk and approved in test")
    assert store.approval(finding.id)
    changed = replace(finding, evidence={"missing_flags": ["Different"]})
    store.upsert(changed)
    assert store.approval(finding.id) is None


def test_approval_requires_reason_and_open_finding(store, snapshot):
    f = detect(snapshot)[0]
    store.upsert(f)
    import pytest
    with pytest.raises(ValueError):
        store.approve(f.id, "reviewer", "yes")
    with pytest.raises(ValueError):
        store.approve("missing", "reviewer", "This is a detailed reason")


def test_audit_chain_tamper_detection(store, snapshot):
    f = detect(snapshot)[0]
    store.upsert(f)
    assert store.verify_audit_chain()
    store.db.execute("UPDATE audit SET event='forged' WHERE sequence=1")
    store.db.commit()
    assert not store.verify_audit_chain()


def test_metric_counts_resolved(store, snapshot):
    f = detect(snapshot)[0]
    store.upsert(f)
    store.record_attempt(f.id, "tester", "SUCCESS", {"synthetic": True}, verified=True)
    assert store.metrics()["resolved_findings"] == 1
    assert store.metrics()["remediation_success_rate"] == 1
    store.upsert(f)
    assert store.metrics()["open_findings"] == 1
    assert store.approval(f.id) is None


def test_reviewed_false_positive_rate(store, snapshot):
    first, second = detect(snapshot)[:2]
    store.upsert(first)
    store.upsert(second)
    store.review(first.id, "auditor", "FALSE_POSITIVE", "Documented intentional demo behavior")
    store.review(second.id, "auditor", "CONFIRMED", "Verified security policy violation")
    assert store.metrics()["reviewed_false_positive_rate"] == 0.5
    assert store.metrics()["reviewed_findings"] == 2


def test_rule_triage_metrics(store, snapshot):
    f = detect(snapshot)[0]
    store.upsert(f)
    store.record_triage(f.id, "RULE_BASED", 23.5)
    assert store.metrics()["mean_rule_based_triage_latency_ms"] == 23.5


def test_approval_and_review_invalidated_when_evidence_changes(store, snapshot):
    from dataclasses import replace
    f = detect(snapshot)[0]
    store.upsert(f)
    store.approve(f.id, "reviewer", "This is a reason with sufficient length")
    store.review(f.id, "reviewer", "FALSE_POSITIVE", "Verified accepted change in synthetic data")
    changed = replace(f, evidence={"missing_flags": []})
    store.upsert(changed)
    assert store.approval(f.id) is None
    assert store.metrics()["reviewed_findings"] == 0
