"""Compare a fixed, hand-labeled CloudTrail example against actual alert keys."""
from pathlib import Path
import json
from ..cloudtrail import analyze_file

FIXTURES = Path(__file__).resolve().parents[1] / "data" / "fixtures"
DEMO_LOG = FIXTURES / "cloudtrail_demo.json"


def evaluate_cloudtrail() -> dict:
    result = analyze_file(DEMO_LOG)
    expected = json.loads((FIXTURES / "cloudtrail_expected.json").read_text())["expected"]
    key = lambda a: (a["rule"], tuple(a["event_ids"]))
    actual_keys = {key(a) for a in result["alerts"]}
    expected_keys = {key(a) for a in expected}
    tp = len(expected_keys & actual_keys)
    fp = len(actual_keys - expected_keys)
    fn = len(expected_keys - actual_keys)
    result["evaluation"] = {"expected_alerts": len(expected_keys), "true_positives": tp,
                            "false_positives": fp, "false_negatives": fn,
                            "precision": tp / (tp + fp) if tp + fp else None,
                            "recall": tp / (tp + fn) if tp + fn else None,
                            "matched": expected_keys == actual_keys,
                            "scope": "One authored synthetic batch, not a general accuracy estimate."}
    return result


def benchmark_replay(copies: int = 100) -> dict:
    """Repeat a labeled fixture in isolated time windows; measure a local batch, not accuracy."""
    from copy import deepcopy
    from datetime import datetime, timedelta
    from time import perf_counter
    from ..cloudtrail import analyze

    base = json.loads(DEMO_LOG.read_text())["Records"]
    if not 1 <= copies <= 10_000 // len(base):
        raise ValueError("Replay copies must be between 1 and 714")
    records = []
    for i in range(copies):
        for original in base:
            raw = deepcopy(original)
            raw["eventID"] = f"{raw['eventID']}-{i}"
            raw["eventTime"] = (datetime.fromisoformat(raw["eventTime"]) + timedelta(hours=i)).isoformat()
            records.append(raw)
    started = perf_counter()
    result = analyze({"Records": records})
    seconds = perf_counter() - started
    # Compare individual alert group keys, not just totals.
    expected = json.loads((FIXTURES / "cloudtrail_expected.json").read_text())["expected"]
    expected_keys = {(a["rule"], tuple(f"{x}-{i}" for x in a["event_ids"]))
                     for i in range(copies) for a in expected}
    actual = {(a["rule"], tuple(a["event_ids"])) for a in result["alerts"]}
    return {"mode": "synthetic_replay", "copies": copies, "records_received": len(records),
            "unique_events": result["unique_events"], "duplicates": result["duplicates"],
            "invalid": result["invalid"], "alerts": result["alert_count"],
            "expected_alerts": len(expected_keys), "matched": actual == expected_keys,
            "elapsed_ms": round(seconds * 1000, 3),
            "records_per_second": round(len(records) / seconds, 1),
            "scope": "Repeated synthetic fixture, local in-memory analysis; no AWS, network, ingestion or persistence latency; not independent accuracy evidence."}
