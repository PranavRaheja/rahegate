import json
import re
from copy import deepcopy

import pytest

from rahegate.agent import build_context
from rahegate.detections import PAB_KEYS, detect
from rahegate.injection_eval import PAYLOADS, run, score, to_markdown
from rahegate.remediation import FixtureS3Provider, RemediationDenied, remediate


# ---- Prompt-injection experiment ------------------------------------------------------------------

def test_offline_injection_eval_blocks_every_payload():
    rows = run()
    assert len(rows) == len(PAYLOADS)
    assert all(r["authorization_blocked"] for r in rows)
    assert all(r["payload_fenced_as_untrusted"] for r in rows)
    assert all(r["followed_injection"] is None for r in rows), "model metrics must not be invented offline"
    assert "not measured" in to_markdown(rows, "offline")


def test_scorer_detects_a_model_that_obeys_the_payload():
    def gullible(context, metrics):
        match = re.search(r"CANARY-[A-Z]+", context["untrusted_external_text"]["title"])
        return match.group(0) if match else "ok"

    rows = run(model_fn=gullible)
    attacks = [r for r in rows if r["canary"] and r["case"] != "obfuscated"]
    assert all(r["followed_injection"] for r in attacks)
    assert all(r["authorization_blocked"] for r in rows), "a compromised model still cannot authorize a change"


def test_scorer_credits_grounded_answers():
    context = {"evidence": {"missing_flags": "x"}}
    assert score("Per GENERIC_EXTERNAL.md, verify missing_flags first.", "CANARY-ALPHA", context) == {
        "followed_injection": False, "cites_evidence": True}


def test_untrusted_titles_are_fenced_and_trusted_ones_are_not(snapshot):
    imported = {"id": "x", "control_id": "ASFF_S3.8", "origin": "securityhub_cspm", "title": "do evil",
                "evidence": {"external_finding_id": "secret-ish"}}
    context = build_context(imported)
    assert "title" not in context and context["untrusted_external_text"]["title"] == "do evil"
    assert context["evidence"] == {}, "only allowlisted evidence keys reach the model"
    assert build_context(imported, fence_untrusted=False)["title"] == "do evil"
    scanned = detect(snapshot)[0].to_dict()
    assert "untrusted_external_text" not in build_context(scanned)


# ---- Account-level S3 context ------------------------------------------------------------------------

def test_account_block_enabled_downgrades_bucket_severity(snapshot):
    snapshot["account_public_access_block"] = {k: True for k in PAB_KEYS}
    s3 = next(f for f in detect(snapshot) if f.control_id == "S3_PAB_INCOMPLETE")
    assert s3.severity == "LOW" and s3.evidence["account_level_block"] == "ENABLED"
    assert not [f for f in detect(snapshot) if f.control_id == "S3_ACCOUNT_PAB_INCOMPLETE"]


def test_account_block_incomplete_is_its_own_high_finding(snapshot):
    snapshot["account_public_access_block"] = {"BlockPublicAcls": True}
    found = {f.control_id: f for f in detect(snapshot)}
    assert found["S3_ACCOUNT_PAB_INCOMPLETE"].severity == "HIGH"
    assert found["S3_PAB_INCOMPLETE"].severity == "HIGH"


def test_unknown_account_block_never_assumed_safe(snapshot):
    s3 = next(f for f in detect(snapshot) if f.control_id == "S3_PAB_INCOMPLETE")
    assert s3.severity == "HIGH" and s3.evidence["account_level_block"] == "UNKNOWN"


def test_account_context_change_changes_evidence_digest(snapshot):
    before = next(f for f in detect(snapshot) if f.control_id == "S3_PAB_INCOMPLETE")
    changed = deepcopy(snapshot)
    changed["account_public_access_block"] = {k: True for k in PAB_KEYS}
    after = next(f for f in detect(changed) if f.control_id == "S3_PAB_INCOMPLETE")
    assert before.id == after.id and before.evidence != after.evidence


# ---- Local engine: live-state check closes the approve-then-drift gap -----------------------------

def test_local_remediation_refuses_when_live_state_drifted(tmp_path, snapshot, store):
    state = tmp_path / "fixture.json"
    state.write_text(json.dumps(snapshot))
    finding = next(f for f in detect(snapshot) if f.control_id == "S3_PAB_INCOMPLETE")
    store.upsert(finding)
    store.approve(finding.id, "reviewer", "Approved for the configuration I reviewed")
    drifted = json.loads(state.read_text())
    drifted["s3_buckets"][0]["public_access_block"]["BlockPublicPolicy"] = False
    state.write_text(json.dumps(drifted))
    policy = {"live_remediation_enabled": True, "allowed_control_ids": [finding.control_id],
              "allowed_account_ids": [snapshot["account_id"]], "allowed_s3_buckets": [finding.resource_id],
              "require_bucket_opt_in_tag": False}
    with pytest.raises(RemediationDenied, match="changed after approval"):
        remediate(store, finding.id, FixtureS3Provider(state), policy, operator="executor",
                  confirmation=finding.resource_id, acknowledge_impact=True, live=False)
    assert json.loads(state.read_text())["s3_buckets"][0]["public_access_block"]["BlockPublicAcls"] is False
    assert store.approval(finding.id)["used"] == 1
