import json
from pathlib import Path
import pytest
from rahegate.ingestion import EventFormatError, parse_asff_event
from rahegate.remediation import plan

EVENT = Path(__file__).resolve().parents[1] / "fixtures" / "securityhub_asff_event.json"


def test_asff_ingests_and_deduplicates_event(store):
    event = json.loads(EVENT.read_text())
    id_, findings = parse_asff_event(event)
    assert len(findings) == 1
    assert findings[0].origin == "securityhub_cspm"
    assert store.record_event_once(id_, findings)
    assert not store.record_event_once(id_, findings)
    assert store.get(findings[0].id)["observations"] == 1
    assert store.verify_audit_chain()
    assert plan(store.get(findings[0].id), None)["supported"] is False


def test_asff_rejects_ocsf_v2():
    event = json.loads(EVENT.read_text())
    event["detail-type"] = "Findings Imported V2"
    with pytest.raises(EventFormatError):
        parse_asff_event(event)


def test_passed_finding_ignored():
    event = json.loads(EVENT.read_text())
    event["detail"]["findings"][0]["Compliance"]["Status"] = "PASSED"
    assert parse_asff_event(event)[1] == []


def test_event_ingestion_is_atomic(store, snapshot):
    from rahegate.detections import detect
    f = detect(snapshot)[0]
    # Invalid second finding should roll back first and message marker.
    with pytest.raises(AttributeError):
        store.record_event_once("evt-test", [f, None])
    assert store.get(f.id) is None
    assert store.verify_audit_chain()


def test_malformed_asff_inputs_are_rejected_cleanly():
    event = json.loads(EVENT.read_text())
    event["detail"] = None
    with pytest.raises(EventFormatError):
        parse_asff_event(event)
    event["detail"] = {"findings": "not-a-list"}
    with pytest.raises(EventFormatError):
        parse_asff_event(event)
    event["detail"] = {"findings": [{"Compliance": None, "Resources": []}]}
    assert parse_asff_event(event)[1] == []
