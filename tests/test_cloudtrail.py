import copy
import json
import pytest

from rahegate.cloudtrail import analyze, analyze_file
from rahegate.evaluation.cloudtrail import DEMO_LOG, evaluate_cloudtrail
from rahegate.cli import main


@pytest.fixture
def records():
    return json.loads(DEMO_LOG.read_text())["Records"]


def test_labeled_result():
    result = evaluate_cloudtrail()
    assert result["records_received"] == 14
    assert result["unique_events"] == 13
    assert result["duplicates"] == 1
    assert result["alert_count"] == 4
    assert result["evaluation"]["matched"]
    assert all(a["remediation_allowed"] is False for a in result["alerts"])


def test_unsorted_input_is_deterministic(records):
    assert analyze({"Records": records})["alerts"] == analyze({"Records": list(reversed(records))})["alerts"]


def test_duplicate_does_not_count_as_third_failure(records):
    first = next(r for r in records if r["eventID"] == "demo-004")
    second = next(r for r in records if r["eventID"] == "demo-005")
    result = analyze({"Records": [first, second, copy.deepcopy(second)]})
    assert result["duplicates"] == 1 and result["alert_count"] == 0


def test_conflicting_duplicate_fails_closed(records):
    r = records[0]
    different = dict(r, eventName="CreateUser")
    with pytest.raises(ValueError, match="Conflicting"):
        analyze({"Records": [r, different]})


def test_failed_policy_change_not_reported(records):
    r = next(r for r in records if r["eventID"] == "demo-007")
    assert analyze({"Records": [r]})["alert_count"] == 0


def test_different_service_not_reported(records):
    r = next(r for r in records if r["eventID"] == "demo-001")
    assert analyze({"Records": [dict(r, eventSource="s3.amazonaws.com")]})["alert_count"] == 0


def test_five_minute_boundary(records):
    sample = next(r for r in records if r["eventID"] == "demo-004")
    events = [dict(sample,eventID=str(i),eventTime=t) for i,t in enumerate(
        ["2026-01-01T12:00:00Z", "2026-01-01T12:02:00Z", "2026-01-01T12:05:00Z"])]
    assert analyze({"Records": events})["alert_count"] == 1
    events[-1]["eventTime"] = "2026-01-01T12:05:01Z"
    assert analyze({"Records": events})["alert_count"] == 0


def test_separate_accounts_and_actors(records):
    others = [r for r in records if r["eventID"] in {"demo-010","demo-011","demo-012","demo-013"}]
    assert analyze({"Records": others})["alert_count"] == 0
    sample = next(r for r in records if r["eventID"] == "demo-004")
    split = [dict(sample,eventID=str(i),userIdentity=dict(sample["userIdentity"],arn=f"actor:{i}")) for i in range(3)]
    assert analyze({"Records": split})["alert_count"] == 0


def test_invalid_and_ignored_records(records):
    r = records[0]
    result = analyze({"Records": [None, dict(r,eventTime="not-a-date"), dict(r,eventTime="2026-01-01T10:00:00"),dict(r,eventType="AwsServiceEvent"),dict(r,eventCategory="Data")]})
    assert result["invalid"] == 3 and result["ignored"] == 2 and result["unique_events"] == 0


@pytest.mark.parametrize("bad", [{}, {"Records":"bad"}, {"Records":[None]*10001}])
def test_bad_batches(bad):
    with pytest.raises(ValueError):
        analyze(bad)


def test_cli_and_no_overwrite(tmp_path):
    out = tmp_path / "result.json"
    assert main(["analyze-cloudtrail","--file",str(DEMO_LOG),"--out",str(out)]) == 0
    assert json.loads(out.read_text())["alert_count"] == 4
    copy_path = tmp_path / "source.json"
    copy_path.write_bytes(DEMO_LOG.read_bytes())
    assert main(["analyze-cloudtrail","--file",str(copy_path),"--out",str(copy_path)]) == 2
    assert copy_path.read_bytes() == DEMO_LOG.read_bytes()


def test_max_file_size(tmp_path):
    file = tmp_path / "large.json"
    file.write_bytes(b" "*10_000_001)
    with pytest.raises(ValueError,match="10 MB"):
        analyze_file(file)


def test_replay_benchmark(tmp_path):
    from rahegate.evaluation.cloudtrail import benchmark_replay
    result = benchmark_replay(5)
    assert result["records_received"] == 70 and result["unique_events"] == 65
    assert result["duplicates"] == 5 and result["alerts"] == 20 and result["matched"]
    with pytest.raises(ValueError):
        benchmark_replay(715)
    out = tmp_path / "replay.json"
    assert main(["benchmark-cloudtrail","--copies","2","--out",str(out)]) == 0
    assert json.loads(out.read_text())["matched"]
