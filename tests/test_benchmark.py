import json
from rahegate.evaluation.benchmark import evaluate
from rahegate.cli import main
import pytest


def test_labeled_corpus_passes():
    result = evaluate(2)
    assert result["scenario_count"] == 20
    assert result["passed"] == 20
    assert result["negative_cases"] > 0
    assert result["precision"] == result["recall"] == 1
    assert result["timed_evaluations"] == 40
    assert result["p50_ms"] <= result["p95_ms"]


def test_benchmark_reports_mismatches(monkeypatch):
    import rahegate.evaluation.benchmark as benchmark
    monkeypatch.setattr(benchmark, "detect", lambda snapshot: [])
    result = benchmark.evaluate(1)
    assert result["false_negatives"] > 0
    assert result["passed"] < result["scenario_count"]
    assert result["precision"] is None
    assert result["recall"] == 0


@pytest.mark.parametrize("runs", [0, 1001])
def test_bounded_runs(runs):
    with pytest.raises(ValueError):
        evaluate(runs)


def test_cli_persists_results(tmp_path):
    out = tmp_path / "benchmark.json"
    assert main(["benchmark", "--runs", "1", "--out", str(out)]) == 0
    assert json.loads(out.read_text())["mode"] == "synthetic_posture"
