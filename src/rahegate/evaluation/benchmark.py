"""Reproducible synthetic posture evaluation; not a live AWS or accuracy-at-scale claim."""
from __future__ import annotations

import json
import math
from pathlib import Path
from statistics import median
from time import perf_counter_ns

from ..detections import detect
from ..models import utcnow

DATASET = Path(__file__).resolve().parents[1] / "data" / "fixtures" / "benchmark_cases.json"


def _pairs(items):
    return {(a["control_id"], a["resource_id"]) for a in items}


def evaluate(runs: int = 30) -> dict:
    if not 1 <= runs <= 1000:
        raise ValueError("Benchmark repetitions must be between 1 and 1000")
    cases = json.loads(DATASET.read_text())["cases"]
    results = []
    durations = []
    tp = fp = fn = 0
    for case in cases:
        expected = _pairs(case["expected"])
        observed = {(f.control_id, f.resource_id) for f in detect(case["snapshot"])}
        tp += len(expected & observed)
        fp += len(observed - expected)
        fn += len(expected - observed)
        results.append({"name": case["name"], "expected": sorted(map(list, expected)),
                        "observed": sorted(map(list, observed)),
                        "passed": expected == observed, "kind": "positive" if expected else "negative"})
        for _ in range(runs):
            start = perf_counter_ns()
            detect(case["snapshot"])
            durations.append((perf_counter_ns() - start) / 1_000_000)
    elapsed = sum(durations)
    return {"schema_version": 1, "mode": "synthetic_posture", "generated_at": utcnow(),
            "scenario_count": len(cases), "passed": sum(r["passed"] for r in results),
            "negative_cases": sum(r["kind"] == "negative" for r in results),
            "true_positives": tp, "false_positives": fp, "false_negatives": fn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "repetitions_per_case": runs, "timed_evaluations": len(durations),
            "p50_ms": round(median(durations), 4),
            "p95_ms": round(sorted(durations)[math.ceil(.95 * len(durations)) - 1], 4),
            "detector_evaluations_per_second": round(len(durations) / (elapsed / 1000), 1) if elapsed else None,
            "scope": "Local detector calls only; excludes AWS API latency, cloud workflows, model inference and deployment. Hand-labeled synthetic dataset, not a general accuracy estimate.",
            "cases": results}
